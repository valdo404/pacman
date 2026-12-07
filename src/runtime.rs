//! Execution of PAC scripts with the boa JavaScript engine.
//!
//! A boa `Context` is not `Send`, so each script is loaded in a small pool of
//! dedicated worker threads; requests are dispatched to them over a channel.

use crate::builtins::{self, Arg, Clock, Resolver};
use crate::proxy_types::ProxyType;
use boa_engine::{js_string, Context, JsArgs, JsResult, JsValue, NativeFunction, Source};
use std::fmt;
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq)]
pub enum RuntimeError {
    /// The script could not be loaded (syntax error, top level exception, ...).
    Load(String),
    /// `FindProxyForURL` threw or is missing.
    Eval(String),
    /// The returned string is not a valid proxy list.
    InvalidResult(String),
    /// The worker pool is gone.
    Unavailable,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::Load(e) => write!(f, "cannot load PAC script: {e}"),
            RuntimeError::Eval(e) => write!(f, "FindProxyForURL failed: {e}"),
            RuntimeError::InvalidResult(r) => write!(f, "invalid FindProxyForURL result: {r:?}"),
            RuntimeError::Unavailable => write!(f, "PAC runtime is not available"),
        }
    }
}

impl std::error::Error for RuntimeError {}

/// Services exposed to the script.
#[derive(Clone)]
pub struct Environment {
    pub resolver: Arc<dyn Resolver>,
    pub clock: Arc<dyn Clock>,
}

impl Default for Environment {
    fn default() -> Self {
        Self {
            resolver: Arc::new(builtins::SystemResolver::default()),
            clock: Arc::new(builtins::SystemClock),
        }
    }
}

struct Job {
    url: String,
    host: String,
    reply: oneshot::Sender<Result<String, RuntimeError>>,
}

/// A loaded PAC script. Cheap to clone; all clones share the worker pool.
#[derive(Clone)]
pub struct PacRuntime {
    jobs: mpsc::Sender<Job>,
}

impl PacRuntime {
    /// Loads `source` into `workers` JavaScript contexts.
    pub fn new(source: &str, env: Environment, workers: usize) -> Result<Self, RuntimeError> {
        // Fail fast on scripts that do not load.
        new_context(source, env.clone())?;

        let (jobs, receiver) = mpsc::channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        for index in 0..workers.max(1) {
            let receiver = receiver.clone();
            let source = source.to_string();
            let env = env.clone();
            std::thread::Builder::new()
                .name(format!("pac-worker-{index}"))
                .spawn(move || worker(source, env, receiver))
                .map_err(|e| RuntimeError::Load(e.to_string()))?;
        }
        Ok(Self { jobs })
    }

    /// Calls `FindProxyForURL(url, host)` and returns the raw result string.
    pub async fn find_proxy_raw(&self, url: &str, host: &str) -> Result<String, RuntimeError> {
        let (reply, response) = oneshot::channel();
        self.jobs
            .send(Job { url: url.to_string(), host: host.to_string(), reply })
            .map_err(|_| RuntimeError::Unavailable)?;
        response.await.map_err(|_| RuntimeError::Unavailable)?
    }

    /// Calls `FindProxyForURL(url, host)` and parses the result into an ordered fallback list.
    pub async fn find_proxy(&self, url: &str, host: &str) -> Result<Vec<ProxyType>, RuntimeError> {
        let raw = self.find_proxy_raw(url, host).await?;
        parse_result(&raw)
    }
}

/// Parses a `FindProxyForURL` result. An empty result means `DIRECT`.
pub fn parse_result(raw: &str) -> Result<Vec<ProxyType>, RuntimeError> {
    if raw.trim().is_empty() || raw == "undefined" || raw == "null" {
        return Ok(vec![ProxyType::Direct]);
    }
    match ProxyType::from_str(raw) {
        Some(ProxyType::ProxyFallbackChain(chain)) => Ok(chain),
        Some(single) => Ok(vec![single]),
        None => Err(RuntimeError::InvalidResult(raw.to_string())),
    }
}

/// A loaded script bound to one JavaScript context, for synchronous callers.
///
/// Globals persist between calls, as in browsers.
pub struct Script {
    context: Context,
}

impl Script {
    pub fn new(source: &str, env: Environment) -> Result<Self, RuntimeError> {
        Ok(Self { context: new_context(source, env)? })
    }

    pub fn find_proxy_raw(&mut self, url: &str, host: &str) -> Result<String, RuntimeError> {
        call_find_proxy(&mut self.context, url, host)
    }
}

fn worker(source: String, env: Environment, receiver: Arc<Mutex<mpsc::Receiver<Job>>>) {
    let mut context = match new_context(&source, env) {
        Ok(context) => context,
        Err(e) => {
            tracing::error!("PAC worker failed to start: {e}");
            return;
        }
    };
    loop {
        let job = match receiver.lock() {
            Ok(rx) => match rx.recv() {
                Ok(job) => job,
                Err(_) => return,
            },
            Err(_) => return,
        };
        let result = call_find_proxy(&mut context, &job.url, &job.host);
        let _ = job.reply.send(result);
    }
}

fn call_find_proxy(context: &mut Context, url: &str, host: &str) -> Result<String, RuntimeError> {
    let function = context
        .global_object()
        .get(js_string!("FindProxyForURL"), context)
        .map_err(|e| RuntimeError::Eval(e.to_string()))?;
    let Some(function) = function.as_callable() else {
        return Err(RuntimeError::Eval("FindProxyForURL is not a function".into()));
    };
    let args = [JsValue::from(js_string!(url)), JsValue::from(js_string!(host))];
    let value = function
        .call(&JsValue::undefined(), &args, context)
        .map_err(|e| RuntimeError::Eval(e.to_string()))?;
    if value.is_undefined() || value.is_null() {
        return Ok(String::new());
    }
    value
        .to_string(context)
        .map(|s| s.to_std_string_escaped())
        .map_err(|e| RuntimeError::Eval(e.to_string()))
}

/// Legacy functions that browsers provide and boa does not (ECMAScript Annex B).
const PRELUDE: &str = r#"
if (typeof String.prototype.substr !== "function") {
    Object.defineProperty(String.prototype, "substr", {
        value: function (start, length) {
            var size = String(this).length;
            start = Math.trunc(+start) || 0;
            if (start < 0) start = Math.max(size + start, 0);
            length = length === undefined ? size - start : Math.trunc(+length) || 0;
            if (length <= 0 || start >= size) return "";
            return String(this).substring(start, Math.min(start + length, size));
        },
        writable: true,
        configurable: true,
    });
}
"#;

fn new_context(source: &str, env: Environment) -> Result<Context, RuntimeError> {
    let mut context = Context::default();
    context.runtime_limits_mut().set_loop_iteration_limit(1_000_000);
    context.runtime_limits_mut().set_recursion_limit(512);
    context.insert_data(env);
    register_builtins(&mut context).map_err(|e| RuntimeError::Load(e.to_string()))?;
    context
        .eval(Source::from_bytes(PRELUDE.as_bytes()))
        .map_err(|e| RuntimeError::Load(format!("prelude: {e}")))?;
    context
        .eval(Source::from_bytes(source.as_bytes()))
        .map_err(|e| RuntimeError::Load(e.to_string()))?;
    Ok(context)
}

fn env(context: &Context) -> Environment {
    context.get_data::<Environment>().cloned().unwrap_or_default()
}

fn str_arg(args: &[JsValue], index: usize, context: &mut Context) -> JsResult<String> {
    Ok(args.get_or_undefined(index).to_string(context)?.to_std_string_escaped())
}

fn time_args(args: &[JsValue], context: &mut Context) -> JsResult<Vec<Arg>> {
    args.iter()
        .map(|v| {
            if let Some(n) = v.as_number() {
                Ok(Arg::Num(n as i64))
            } else {
                Ok(Arg::Str(v.to_string(context)?.to_std_string_escaped()))
            }
        })
        .collect()
}

fn ip_list(ips: impl IntoIterator<Item = IpAddr>) -> String {
    ips.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(";")
}

type Native = fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>;

fn register_builtins(context: &mut Context) -> JsResult<()> {
    let functions: &[(&str, usize, Native)] = &[
        ("isPlainHostName", 1, |_, a, c| Ok(builtins::is_plain_host_name(&str_arg(a, 0, c)?).into())),
        ("dnsDomainIs", 2, |_, a, c| Ok(builtins::dns_domain_is(&str_arg(a, 0, c)?, &str_arg(a, 1, c)?).into())),
        ("localHostOrDomainIs", 2, |_, a, c| {
            Ok(builtins::local_host_or_domain_is(&str_arg(a, 0, c)?, &str_arg(a, 1, c)?).into())
        }),
        ("isResolvable", 1, |_, a, c| Ok(builtins::is_resolvable(env(c).resolver.as_ref(), &str_arg(a, 0, c)?).into())),
        ("isResolvableEx", 1, |_, a, c| Ok(builtins::is_resolvable(env(c).resolver.as_ref(), &str_arg(a, 0, c)?).into())),
        ("isInNet", 3, |_, a, c| {
            let (host, pattern, mask) = (str_arg(a, 0, c)?, str_arg(a, 1, c)?, str_arg(a, 2, c)?);
            Ok(builtins::is_in_net(env(c).resolver.as_ref(), &host, &pattern, &mask).into())
        }),
        ("isInNetEx", 2, |_, a, c| {
            let (host, prefix) = (str_arg(a, 0, c)?, str_arg(a, 1, c)?);
            Ok(builtins::is_in_net_ex(env(c).resolver.as_ref(), &host, &prefix).into())
        }),
        ("dnsResolve", 1, |_, a, c| {
            Ok(match builtins::dns_resolve(env(c).resolver.as_ref(), &str_arg(a, 0, c)?) {
                Some(ip) => js_string!(ip).into(),
                None => JsValue::null(),
            })
        }),
        ("dnsResolveEx", 1, |_, a, c| {
            let ip = env(c).resolver.resolve(&str_arg(a, 0, c)?);
            Ok(js_string!(ip_list(ip)).into())
        }),
        ("myIpAddress", 0, |_, _, c| Ok(js_string!(env(c).resolver.my_ip_address().to_string()).into())),
        ("myIpAddressEx", 0, |_, _, c| Ok(js_string!(ip_list([env(c).resolver.my_ip_address()])).into())),
        ("sortIpAddressList", 1, |_, a, c| {
            let mut ips: Vec<IpAddr> = str_arg(a, 0, c)?.split(';').filter_map(|s| s.trim().parse().ok()).collect();
            ips.sort();
            Ok(js_string!(ip_list(ips)).into())
        }),
        ("dnsDomainLevels", 1, |_, a, c| Ok((builtins::dns_domain_levels(&str_arg(a, 0, c)?) as i32).into())),
        ("shExpMatch", 2, |_, a, c| Ok(builtins::sh_exp_match(&str_arg(a, 0, c)?, &str_arg(a, 1, c)?).into())),
        ("convert_addr", 1, |_, a, c| Ok(builtins::convert_addr(&str_arg(a, 0, c)?).into())),
        ("weekdayRange", 3, |_, a, c| {
            let args = time_args(a, c)?;
            Ok(builtins::weekday_range(env(c).clock.as_ref(), &args).into())
        }),
        ("dateRange", 7, |_, a, c| {
            let args = time_args(a, c)?;
            Ok(builtins::date_range(env(c).clock.as_ref(), &args).into())
        }),
        ("timeRange", 7, |_, a, c| {
            let args = time_args(a, c)?;
            Ok(builtins::time_range(env(c).clock.as_ref(), &args).into())
        }),
        ("alert", 1, |_, a, c| {
            tracing::info!(target: "pac", "alert: {}", str_arg(a, 0, c)?);
            Ok(JsValue::undefined())
        }),
    ];
    for (name, length, function) in functions {
        context.register_global_callable(js_string!(*name), *length, NativeFunction::from_fn_ptr(*function))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::{FixedClock, StaticResolver};
    use chrono::{FixedOffset, TimeZone};

    fn find_proxy_once(source: &str, env: Environment, url: &str, host: &str) -> Result<String, RuntimeError> {
        Script::new(source, env)?.find_proxy_raw(url, host)
    }

    fn test_env() -> Environment {
        let mut resolver = StaticResolver::default();
        resolver.hosts.insert("intranet.corp".into(), "10.1.2.3".parse().unwrap());
        resolver.hosts.insert("www.example.com".into(), "93.184.216.34".parse().unwrap());
        resolver.my_ip = Some("172.30.0.12".parse().unwrap());
        let tz = FixedOffset::east_opt(0).unwrap();
        Environment {
            resolver: Arc::new(resolver),
            clock: Arc::new(FixedClock(tz.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap())),
        }
    }

    fn example(name: &str) -> String {
        std::fs::read_to_string(format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn evaluates_simple_script() {
        let pac = r#"
            function FindProxyForURL(url, host) {
                if (isInNet(host, "10.0.0.0", "255.0.0.0")) return "DIRECT";
                if (url.substring(0, 5) == "http:") return "PROXY 10.0.1.1:3128";
                return "PROXY a.example:8080; SOCKS5 b.example:1080; DIRECT";
            }"#;
        let env = test_env();
        assert_eq!(find_proxy_once(pac, env.clone(), "http://intranet.corp/", "intranet.corp").unwrap(), "DIRECT");
        assert_eq!(find_proxy_once(pac, env.clone(), "http://www.example.com/", "www.example.com").unwrap(), "PROXY 10.0.1.1:3128");
        let raw = find_proxy_once(pac, env, "https://www.example.com/", "www.example.com").unwrap();
        assert_eq!(parse_result(&raw).unwrap().len(), 3);
    }

    #[test]
    fn evaluates_script_with_variables_and_loops() {
        let pac = example("complicated.pac").replace("${asg_hostname}", "proxy.corp");
        let env = test_env();
        // plain host names are sent direct
        assert_eq!(find_proxy_once(&pac, env.clone(), "http://intranet/", "intranet").unwrap(), "DIRECT");
        // the client is in 172.30.0.0/24, which has a dedicated proxy
        assert_eq!(
            find_proxy_once(&pac, env, "http://www.example.com/", "www.example.com").unwrap(),
            "PROXY 172.30.0.1:8080"
        );
    }

    #[test]
    fn personal_pac_file() {
        let pac = example("personal.pac");
        let raw = find_proxy_once(&pac, test_env(), "http://www.example.com/", "www.example.com").unwrap();
        assert!(parse_result(&raw).is_ok(), "{raw}");
    }

    #[test]
    fn errors() {
        assert!(matches!(find_proxy_once("function (", test_env(), "", ""), Err(RuntimeError::Load(_))));
        assert!(matches!(find_proxy_once("var x = 1;", test_env(), "", ""), Err(RuntimeError::Eval(_))));
        assert!(matches!(
            find_proxy_once("function FindProxyForURL() { throw 'boom'; }", test_env(), "", ""),
            Err(RuntimeError::Eval(_))
        ));
        assert!(matches!(
            find_proxy_once("function FindProxyForURL() { while (true) {} }", test_env(), "", ""),
            Err(RuntimeError::Eval(_))
        ));
        assert!(parse_result("PROXY ${GATEWAY}:9400").is_err());
        assert_eq!(parse_result("").unwrap(), vec![ProxyType::Direct]);
    }

    #[tokio::test]
    async fn worker_pool() {
        let pac = r#"function FindProxyForURL(url, host) { return dnsDomainIs(host, ".corp") ? "DIRECT" : "PROXY p.example:3128"; }"#;
        let runtime = PacRuntime::new(pac, test_env(), 2).unwrap();
        let mut handles = Vec::new();
        for i in 0..20 {
            let runtime = runtime.clone();
            handles.push(tokio::spawn(async move {
                let host = if i % 2 == 0 { "intranet.corp" } else { "www.example.com" };
                (i, runtime.find_proxy(&format!("http://{host}/"), host).await.unwrap())
            }));
        }
        for handle in handles {
            let (i, decision) = handle.await.unwrap();
            let expected = if i % 2 == 0 {
                ProxyType::Direct
            } else {
                ProxyType::Generic { host: "p.example".into(), port: 3128 }
            };
            assert_eq!(decision, vec![expected]);
        }
    }
}
