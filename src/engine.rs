//! Decision engines answering `FindProxyForURL(url, host)`.
//!
//! - [`JsEngine`] executes the PAC script with the JavaScript runtime (boa).
//! - [`RulebookEngine`] evaluates a compiled [`Rulebook`] natively; the parts
//!   that the static analysis could not translate are delegated to the
//!   JavaScript runtime when the original script is embedded in the rulebook.

use crate::analysis;
use crate::grammar::{self, Context, Outcome, Rulebook};
use crate::runtime::{Environment, PacRuntime};
use crate::upstream::{Credentials, Hop, Route};
use std::error::Error;
use std::sync::Arc;

type BoxError = Box<dyn Error + Send + Sync>;

#[async_trait::async_trait]
pub trait PacEngine: Send + Sync {
    /// Routes to try, in order.
    async fn find_proxy(&self, url: &str, host: &str) -> Result<Vec<Route>, BoxError>;
    fn name(&self) -> &'static str;
}

/// Which engine to use for a PAC script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Js,
    Tree,
}

/// A loaded decision source: the engine, and the PAC script served to clients.
pub struct Loaded {
    pub engine: Arc<dyn PacEngine>,
    pub script: String,
    pub rulebook: Option<Arc<Rulebook>>,
}

/// Builds an engine from a PAC script or a rulebook (JSON, detected automatically).
pub fn load(content: &str, kind: EngineKind, env: Environment, workers: usize) -> Result<Loaded, BoxError> {
    if content.trim_start().starts_with('{') {
        let book = Arc::new(Rulebook::from_json(content)?);
        let script = book.source.as_ref().and_then(|s| s.script.clone()).unwrap_or_else(|| book.to_pac());
        let engine = Arc::new(RulebookEngine::new(book.clone(), env, workers)?);
        return Ok(Loaded { engine, script, rulebook: Some(book) });
    }
    match kind {
        EngineKind::Js => Ok(Loaded {
            engine: Arc::new(JsEngine { runtime: PacRuntime::new(content, env, workers)? }),
            script: content.to_string(),
            rulebook: None,
        }),
        EngineKind::Tree => {
            let book = analysis::compile_with(content, &analysis::Options { embed_script: true })?;
            for diagnostic in &book.diagnostics {
                tracing::warn!("PAC analysis: {}", diagnostic.message);
            }
            let book = Arc::new(book);
            let engine = Arc::new(RulebookEngine::new(book.clone(), env, workers)?);
            Ok(Loaded { engine, script: content.to_string(), rulebook: Some(book) })
        }
    }
}

pub struct JsEngine {
    runtime: PacRuntime,
}

#[async_trait::async_trait]
impl PacEngine for JsEngine {
    async fn find_proxy(&self, url: &str, host: &str) -> Result<Vec<Route>, BoxError> {
        Ok(self.runtime.find_proxy(url, host).await?.into_iter().map(Route::new).collect())
    }

    fn name(&self) -> &'static str {
        "js"
    }
}

pub struct RulebookEngine {
    book: Arc<Rulebook>,
    env: Environment,
    /// JavaScript runtime deciding the opaque parts, when the script is embedded.
    fallback: Option<PacRuntime>,
}

impl RulebookEngine {
    pub fn new(book: Arc<Rulebook>, env: Environment, workers: usize) -> Result<Self, BoxError> {
        let fallback = match (&book.source, book.is_static()) {
            (Some(source), false) => match &source.script {
                Some(script) => Some(PacRuntime::new(script, env.clone(), workers)?),
                None => {
                    tracing::warn!("the rulebook has opaque parts and no embedded script: they will go DIRECT");
                    None
                }
            },
            _ => None,
        };
        Ok(Self { book, env, fallback })
    }
}

/// Owned result of a native evaluation.
enum Native {
    Routes(Vec<grammar::Route>),
    Invalid(String),
    Indeterminate(String),
}

#[async_trait::async_trait]
impl PacEngine for RulebookEngine {
    async fn find_proxy(&self, url: &str, host: &str) -> Result<Vec<Route>, BoxError> {
        let (book, env) = (self.book.clone(), self.env.clone());
        let (url_owned, host_owned) = (url.to_string(), host.to_string());
        // Conditions may resolve names: keep blocking calls off the reactor.
        let native = tokio::task::spawn_blocking(move || {
            let ctx = Context { url: &url_owned, host: &host_owned, resolver: env.resolver.as_ref(), clock: env.clock.as_ref() };
            match book.decision.evaluate(&ctx) {
                Ok(Outcome::Invalid(result)) => Native::Invalid(result.to_string()),
                // no decision means DIRECT
                Ok(outcome) => Native::Routes(outcome.routes().unwrap_or_default()),
                Err(e) => Native::Indeterminate(e.to_string()),
            }
        })
        .await?;
        match native {
            Native::Routes(routes) => to_routes(&routes, &credentials_from_env),
            Native::Invalid(result) => Err(format!("invalid FindProxyForURL result: {result}").into()),
            Native::Indeterminate(js) => match &self.fallback {
                Some(runtime) => {
                    tracing::debug!("{url}: `{js}` is decided by the JavaScript runtime");
                    Ok(runtime.find_proxy(url, host).await?.into_iter().map(Route::new).collect())
                }
                None => Err(format!("cannot decide `{js}` without the original script").into()),
            },
        }
    }

    fn name(&self) -> &'static str {
        "rulebook"
    }
}

/// Credentials named `name` in a rulebook (`auth`), read from `PACMAN_AUTH_<NAME>=user:password`.
pub fn credentials_from_env(name: &str) -> Option<Credentials> {
    let variable: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    let value = std::env::var(format!("PACMAN_AUTH_{variable}")).ok()?;
    let (username, password) = value.split_once(':').unwrap_or((&value, ""));
    Some(Credentials { username: username.to_string(), password: password.to_string() })
}

/// Converts grammar routes to the routes of the data plane, chains included.
///
/// A route whose credentials are unknown is skipped: the proxy would refuse it anyway.
fn to_routes(routes: &[grammar::Route], credentials: &dyn Fn(&str) -> Option<Credentials>) -> Result<Vec<Route>, BoxError> {
    let mut out = Vec::new();
    'routes: for route in routes {
        let hops = match route {
            grammar::Route::Direct => &[][..],
            grammar::Route::Proxy { hop } => std::slice::from_ref(hop),
            grammar::Route::Chain { hops } => &hops[..],
        };
        let mut chain = Vec::with_capacity(hops.len());
        for hop in hops {
            let auth = match &hop.auth {
                Some(name) => match credentials(name) {
                    Some(c) => Some(c),
                    None => {
                        tracing::warn!("{route}: no credentials named {name:?} (PACMAN_AUTH_*), skipped");
                        continue 'routes;
                    }
                },
                None => None,
            };
            chain.push(Hop::new(hop.to_proxy_type(), auth));
        }
        out.push(Route::chain(chain));
    }
    if out.is_empty() {
        return Err("no usable route".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::{FixedClock, StaticResolver};
    use crate::proxy_types::ProxyType;
    use chrono::{FixedOffset, TimeZone};

    fn env() -> Environment {
        let tz = FixedOffset::east_opt(0).unwrap();
        let mut resolver = StaticResolver::default();
        resolver.hosts.insert("www.example.com".into(), "93.184.216.34".parse().unwrap());
        Environment { resolver: Arc::new(resolver), clock: Arc::new(FixedClock(tz.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap())) }
    }

    const SCRIPT: &str = r#"
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host)) return "DIRECT";
            if (dnsDomainIs(host, ".opaque.example")) return pick(host);
            if (isResolvable(host)) return "PROXY resolved:3128; DIRECT";
            return "PROXY other:8080";
        }
        function pick(h) { return "SOCKS5 " + h.split(".")[0] + ":1080"; }
    "#;

    fn generic(host: &str, port: u16) -> Route {
        Route::new(ProxyType::Generic { host: host.into(), port })
    }

    #[tokio::test]
    async fn engines_agree() {
        let js = load(SCRIPT, EngineKind::Js, env(), 1).unwrap();
        let tree = load(SCRIPT, EngineKind::Tree, env(), 1).unwrap();
        assert_eq!((js.engine.name(), tree.engine.name()), ("js", "rulebook"));
        assert!(js.rulebook.is_none());
        assert!(!tree.rulebook.as_ref().unwrap().is_static());

        for (url, host, expected) in [
            ("http://intranet/", "intranet", vec![Route::direct()]),
            ("http://www.example.com/", "www.example.com", vec![generic("resolved", 3128), Route::direct()]),
            ("http://nowhere.invalid/", "nowhere.invalid", vec![generic("other", 8080)]),
            // opaque part: decided by the JavaScript fallback
            ("http://a.opaque.example/", "a.opaque.example", vec![Route::new(ProxyType::Socks5 { host: "a".into(), port: 1080 })]),
        ] {
            assert_eq!(js.engine.find_proxy(url, host).await.unwrap(), expected, "{url}");
            assert_eq!(tree.engine.find_proxy(url, host).await.unwrap(), expected, "{url}");
        }
    }

    #[tokio::test]
    async fn rulebooks_are_loaded_from_json() {
        let book = analysis::compile(SCRIPT).unwrap();
        let loaded = load(&book.to_json(), EngineKind::Js, env(), 1).unwrap();
        assert_eq!(loaded.engine.name(), "rulebook");
        // no embedded script: the served PAC is generated from the rulebook
        assert!(loaded.script.contains("function FindProxyForURL"));
        assert_eq!(loaded.engine.find_proxy("http://intranet/", "intranet").await.unwrap(), vec![Route::direct()]);
        // without the script, opaque parts cannot be decided
        assert!(loaded.engine.find_proxy("http://a.opaque.example/", "a.opaque.example").await.is_err());

        let embedded = analysis::compile_with(SCRIPT, &analysis::Options { embed_script: true }).unwrap();
        let loaded = load(&embedded.to_json(), EngineKind::Js, env(), 1).unwrap();
        assert_eq!(loaded.script, SCRIPT);
        assert_eq!(
            loaded.engine.find_proxy("http://b.opaque.example/", "b.opaque.example").await.unwrap(),
            vec![Route::new(ProxyType::Socks5 { host: "b".into(), port: 1080 })]
        );
    }

    #[tokio::test]
    async fn invalid_results_and_chains() {
        let loaded = load(r#"function FindProxyForURL(u, h) { return "BOGUS"; }"#, EngineKind::Tree, env(), 1).unwrap();
        assert!(loaded.engine.find_proxy("http://a/", "a").await.is_err());
        let loaded = load(r#"function FindProxyForURL(u, h) { return null; }"#, EngineKind::Tree, env(), 1).unwrap();
        assert_eq!(loaded.engine.find_proxy("http://a/", "a").await.unwrap(), vec![Route::direct()]);

        let chain = Rulebook::from_json(
            r#"{"version":1,"decision":{"node":"return","routes":[
                {"type":"chain","hops":[{"kind":"http","host":"a","port":1},{"kind":"socks5","host":"b","port":2}]},
                {"type":"direct"}]}}"#,
        )
        .unwrap();
        let loaded = load(&chain.to_json(), EngineKind::Js, env(), 1).unwrap();
        let routes = loaded.engine.find_proxy("http://a/", "a").await.unwrap();
        assert_eq!(routes.iter().map(Route::to_string).collect::<Vec<_>>(), ["HTTP a:1 > SOCKS5 b:2", "DIRECT"]);
    }

    #[test]
    fn credentials_by_name() {
        let hop = |auth: Option<&str>| grammar::Hop {
            kind: grammar::ProxyKind::Socks5,
            host: "s".into(),
            port: 1080,
            auth: auth.map(str::to_string),
        };
        let routes =
            vec![grammar::Route::Chain { hops: vec![hop(None), hop(Some("unknown"))] }, grammar::Route::Proxy { hop: hop(Some("corp")) }];
        let lookup = |name: &str| (name == "corp").then(|| Credentials { username: "u".into(), password: "p".into() });
        let out = to_routes(&routes, &lookup).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].hops[0].credentials.as_ref().unwrap().username, "u");
        assert!(to_routes(&routes[..1], &lookup).is_err());
        assert!(credentials_from_env("pacman test: never set").is_none());
    }
}
