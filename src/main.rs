mod analysis;
mod builtins;
mod config;
mod engine;
mod env_proxy;
mod forwarder;
mod grammar;
mod handler;
mod proxy_types;
mod router;
mod runtime;
mod tunnel;
mod upstream;

#[cfg(test)]
mod e2e_tests;

use clap::{Args, Parser, Subcommand, ValueEnum};
use forwarder::{Forwarder, RoutingForwarder};
use handler::{handle_request, State};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use router::{PacSource, Router};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use upstream::Connector;

type BoxError = Box<dyn Error + Send + Sync>;

#[derive(Parser, Debug)]
#[command(name = "pacman", version, about = "A PAC (proxy auto-config) aware local proxy and PAC toolbox")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the proxy server
    Serve(ServeArgs),
    /// Evaluate a PAC script for one or more URLs
    Eval(EvalArgs),
    /// Compile a PAC script into a rulebook (decision tree stored as JSON)
    #[command(alias = "compile")]
    Analyze(AnalyzeArgs),
    /// Print the JSON Schema of rulebooks
    Schema,
}

#[derive(Args, Debug)]
struct ServeArgs {
    /// PAC script or rulebook (JSON): path, file:// or http(s):// URL
    #[arg(long, alias = "rules")]
    pac: Option<String>,
    /// How PAC scripts are evaluated (rulebooks always use the tree, with the JavaScript runtime for opaque parts)
    #[arg(long, value_enum, default_value_t = Engine::Js)]
    engine: Engine,
    /// Reload the PAC script every N seconds (0 disables)
    #[arg(long, default_value_t = 300)]
    pac_refresh: u64,
    /// Number of JavaScript workers evaluating the PAC script
    #[arg(long, default_value_t = 2)]
    workers: usize,
    /// Plain HTTP proxy listen address
    #[arg(long, alias = "http-addr", default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// TLS proxy listen address (requires --cert and --key)
    #[arg(long, alias = "https-addr", requires_all = ["cert", "key"])]
    tls_listen: Option<SocketAddr>,
    #[arg(short, long)]
    cert: Option<String>,
    #[arg(short, long)]
    key: Option<String>,
    /// Send everything to these upstream proxies (in failover order), ignoring PAC and environment.
    /// `a>b` chains proxies: `b` is reached through `a`
    #[arg(long, value_delimiter = ',')]
    upstream_proxy: Vec<String>,
    /// Do not verify TLS certificates of HTTPS upstream proxies
    #[arg(long)]
    upstream_insecure: bool,
    /// PEM file of certificate authorities trusted for HTTPS upstream proxies, in addition to the system ones
    #[arg(long)]
    upstream_ca: Option<String>,
    /// Ignore http_proxy / https_proxy / all_proxy / no_proxy
    #[arg(long)]
    no_env: bool,
    /// Connection timeout in seconds
    #[arg(long, default_value_t = 10)]
    connect_timeout: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Engine {
    /// Execute the script with the JavaScript engine
    Js,
    /// Evaluate the statically extracted decision tree
    Tree,
}

#[derive(Args, Debug)]
struct EvalArgs {
    /// PAC script: path, file:// or http(s):// URL
    #[arg(long, required_unless_present = "rules")]
    pac: Option<String>,
    /// Rulebook (JSON) produced by `pacman analyze --format json`; implies --engine tree
    #[arg(long, conflicts_with = "pac")]
    rules: Option<String>,
    #[arg(long, value_enum, default_value_t = Engine::Js)]
    engine: Engine,
    /// Pretend the local IP address is this one (myIpAddress)
    #[arg(long)]
    my_ip: Option<std::net::IpAddr>,
    /// Static name resolution, host=ip (repeatable)
    #[arg(long = "resolve", value_parser = parse_resolve)]
    resolve: Vec<(String, std::net::IpAddr)>,
    /// Evaluate at this instant (RFC 3339), for weekdayRange/dateRange/timeRange
    #[arg(long)]
    at: Option<chrono::DateTime<chrono::FixedOffset>>,
    /// URLs to evaluate
    #[arg(required = true)]
    urls: Vec<String>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    /// Human readable decision tree
    Text,
    /// Rulebook (JSON)
    Json,
    /// Equivalent PAC script generated from the rulebook
    #[value(alias = "js")]
    Pac,
}

#[derive(Args, Debug)]
struct AnalyzeArgs {
    /// PAC script: path, file:// or http(s):// URL
    #[arg(long)]
    pac: String,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Keep the original script in the rulebook, to decide its opaque parts at run time
    #[arg(long)]
    embed_script: bool,
    /// Fail (exit code 2) when the rulebook is not fully static
    #[arg(long)]
    strict: bool,
}

fn parse_resolve(value: &str) -> Result<(String, std::net::IpAddr), String> {
    let (host, ip) = value.split_once('=').ok_or("expected host=ip")?;
    Ok((host.to_ascii_lowercase(), ip.parse().map_err(|e| format!("{ip}: {e}"))?))
}

/// Static entries first, then the system resolver.
struct OverrideResolver {
    overrides: builtins::StaticResolver,
    system: builtins::SystemResolver,
}

impl builtins::Resolver for OverrideResolver {
    fn resolve(&self, host: &str) -> Option<std::net::IpAddr> {
        self.overrides.hosts.get(&host.to_ascii_lowercase()).copied().or_else(|| self.system.resolve(host))
    }

    fn my_ip_address(&self) -> std::net::IpAddr {
        self.overrides.my_ip.unwrap_or_else(|| self.system.my_ip_address())
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "pacman=info,pac=info".into()))
        .with_writer(std::io::stderr)
        .init();
    let result = match Cli::parse().command {
        Command::Serve(args) => serve(args).await,
        Command::Eval(args) => eval(args).await,
        Command::Analyze(args) => analyze(args).await,
        Command::Schema => {
            println!("{}", grammar::Rulebook::json_schema());
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn eval(args: EvalArgs) -> Result<(), BoxError> {
    let connector = Connector::new(Duration::from_secs(10), false);
    let resolver = Arc::new(OverrideResolver {
        overrides: builtins::StaticResolver { hosts: args.resolve.into_iter().collect(), my_ip: args.my_ip },
        system: builtins::SystemResolver::default(),
    });
    let clock: Arc<dyn builtins::Clock> = match args.at {
        Some(at) => Arc::new(builtins::FixedClock(at)),
        None => Arc::new(builtins::SystemClock),
    };
    let (script, book) = match (&args.pac, &args.rules) {
        (_, Some(rules)) => {
            let book = grammar::Rulebook::from_json(&router::fetch(rules, &connector).await?)?;
            (book.source.as_ref().and_then(|s| s.script.clone()), Some(book))
        }
        (Some(pac), None) => {
            let script = router::fetch(pac, &connector).await?;
            let book = match args.engine {
                Engine::Tree => Some(analysis::compile(&script)?),
                Engine::Js => None,
            };
            (Some(script), book)
        }
        (None, None) => unreachable!("clap requires --pac or --rules"),
    };
    let env = runtime::Environment { resolver: resolver.clone(), clock: clock.clone() };
    let mut js = match &script {
        Some(script) => Some(runtime::Script::new(script, env)?),
        None => None,
    };
    for url in &args.urls {
        let uri: hyper::Uri = url.parse()?;
        let host = uri.host().ok_or_else(|| format!("{url}: missing host"))?;
        let pac_url = forwarder::pac_url(&uri);
        let decided = match &book {
            Some(book) => {
                let ctx = grammar::Context { url: &pac_url, host, resolver: resolver.as_ref(), clock: clock.as_ref() };
                match book.decision.evaluate(&ctx) {
                    Ok(grammar::Outcome::Routes(routes)) => Some(routes.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("; ")),
                    Ok(grammar::Outcome::Undecided) => Some(String::new()),
                    Ok(grammar::Outcome::Invalid(result)) => Some(format!("invalid result: {result}")),
                    Err(e) if js.is_none() => Some(format!("indeterminate: {e}")),
                    Err(e) => {
                        tracing::info!("{url}: {e}; using the JavaScript runtime");
                        None
                    }
                }
            }
            None => None,
        };
        let result = match (decided, js.as_mut()) {
            (Some(result), _) => result,
            (None, Some(js)) => js.find_proxy_raw(&pac_url, host)?,
            (None, None) => unreachable!("no engine"),
        };
        println!("{url}\t{result}");
    }
    Ok(())
}

async fn analyze(args: AnalyzeArgs) -> Result<(), BoxError> {
    let connector = Connector::new(Duration::from_secs(10), false);
    let script = router::fetch(&args.pac, &connector).await?;
    let book = analysis::compile_with(&script, &analysis::Options { embed_script: args.embed_script })?;
    for diagnostic in &book.diagnostics {
        eprintln!(
            "{:?}: {}{}",
            diagnostic.severity,
            diagnostic.message,
            diagnostic.js.as_ref().map(|js| format!(" [{js}]")).unwrap_or_default()
        );
    }
    let mut routes: Vec<String> = book.decision.routes().iter().map(|r| r.to_string()).collect();
    routes.sort();
    routes.dedup();
    eprintln!(
        "{} nodes, {} distinct routes, {}",
        book.decision.size(),
        routes.len(),
        if book.is_static() { "fully static" } else { "with opaque parts" }
    );
    match args.format {
        Format::Json => println!("{}", book.to_json()),
        Format::Pac => print!("{}", book.to_pac()),
        Format::Text => print!("{}", book.decision.pretty()),
    }
    if args.strict && !book.is_static() {
        eprintln!("error: the rulebook has opaque parts");
        std::process::exit(2);
    }
    Ok(())
}

async fn serve(args: ServeArgs) -> Result<(), BoxError> {
    let upstream_tls = upstream::UpstreamTls {
        insecure: args.upstream_insecure,
        ca: args.upstream_ca.as_deref().map(config::load_certs).transpose()?.unwrap_or_default(),
    };
    let connector = Arc::new(Connector::with_upstream_tls(Duration::from_secs(args.connect_timeout), upstream_tls));

    let fixed = if args.upstream_proxy.is_empty() {
        None
    } else {
        Some(args.upstream_proxy.iter().map(|p| upstream::parse_route(p, env_proxy::parse_proxy_url)).collect::<Result<Vec<_>, _>>()?)
    };
    let env = if args.no_env { env_proxy::EnvProxies::default() } else { env_proxy::EnvProxies::from_env()? };
    if !env.is_empty() {
        tracing::info!("environment proxies take precedence over the PAC script (use --no-env to ignore them)");
    }
    let pac = match &args.pac {
        Some(location) => {
            let kind = match args.engine {
                Engine::Js => engine::EngineKind::Js,
                Engine::Tree => engine::EngineKind::Tree,
            };
            let source = PacSource::load(location, &connector, kind, runtime::Environment::default(), args.workers).await?;
            if args.pac_refresh > 0 {
                source.spawn_refresh(connector.clone(), Duration::from_secs(args.pac_refresh));
            }
            Some(source)
        }
        None => None,
    };

    let pac_script: Option<Box<dyn Fn() -> String + Send + Sync>> =
        pac.clone().map(|p| Box::new(move || p.script()) as Box<dyn Fn() -> String + Send + Sync>);
    type RulesFn = Box<dyn Fn() -> Result<String, String> + Send + Sync>;
    let rules: Option<RulesFn> =
        pac.clone().map(|p| Box::new(move || p.rulebook().map(|b| b.to_json()).map_err(|e| e.to_string())) as RulesFn);
    let forwarder: Arc<dyn Forwarder> = Arc::new(RoutingForwarder::new(Router { fixed, env, pac }, connector));
    let state = Arc::new(State { forwarder, advertised: args.listen.to_string(), pac_script, rules });

    let plain = serve_plain(args.listen, state.clone());
    match (args.tls_listen, args.cert, args.key) {
        (Some(addr), Some(cert), Some(key)) => {
            let tls = TlsAcceptor::from(Arc::new(config::create_tls_config(&cert, &key)?));
            tokio::try_join!(plain, serve_tls(addr, tls, state))?;
        }
        _ => plain.await?,
    }
    Ok(())
}

async fn serve_connection<I>(io: I, state: Arc<State>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| handle_request(req, state.clone()));
    if let Err(e) = http1::Builder::new().preserve_header_case(true).serve_connection(TokioIo::new(io), service).with_upgrades().await {
        tracing::debug!("connection error: {e}");
    }
}

async fn serve_plain(addr: SocketAddr, state: Arc<State>) -> Result<(), BoxError> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("HTTP proxy listening on {addr} (PAC for clients: http://{addr}/proxy.pac)");
    serve_listener(listener, state).await
}

async fn serve_listener(listener: TcpListener, state: Arc<State>) -> Result<(), BoxError> {
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(serve_connection(stream, state.clone()));
    }
}

async fn serve_tls(addr: SocketAddr, acceptor: TlsAcceptor, state: Arc<State>) -> Result<(), BoxError> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("HTTPS proxy listening on {addr}");
    serve_tls_listener(listener, acceptor, state).await
}

async fn serve_tls_listener(listener: TcpListener, acceptor: TlsAcceptor, state: Arc<State>) -> Result<(), BoxError> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            match acceptor.accept(stream).await {
                Ok(tls) => serve_connection(tls, state).await,
                Err(e) => tracing::debug!("TLS handshake with {peer} failed: {e}"),
            }
        });
    }
}
