mod builtins;
mod conditions;
mod config;
mod env_proxy;
mod forwarder;
mod handler;
mod logic;
mod pac;
mod proxy_types;
mod router;
mod runtime;
mod tunnel;
mod upstream;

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
    /// Statically analyze a PAC script and export its decision tree
    Analyze(AnalyzeArgs),
}

#[derive(Args, Debug)]
struct ServeArgs {
    /// PAC script: path, file:// or http(s):// URL
    #[arg(long)]
    pac: Option<String>,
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
    /// Send everything to these upstream proxies (in failover order), ignoring PAC and environment
    #[arg(long, value_delimiter = ',')]
    upstream_proxy: Vec<String>,
    /// Do not verify TLS certificates of HTTPS upstream proxies
    #[arg(long)]
    upstream_insecure: bool,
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
    #[arg(long)]
    pac: String,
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
    Text,
    Json,
    Js,
}

#[derive(Args, Debug)]
struct AnalyzeArgs {
    /// PAC script: path, file:// or http(s):// URL
    #[arg(long)]
    pac: String,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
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
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "pacman=info,pac=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let result = match Cli::parse().command {
        Command::Serve(args) => serve(args).await,
        Command::Eval(args) => eval(args).await,
        Command::Analyze(args) => analyze(args).await,
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn eval(args: EvalArgs) -> Result<(), BoxError> {
    let connector = Connector::new(Duration::from_secs(10), false);
    let script = router::fetch(&args.pac, &connector).await?;
    let resolver = Arc::new(OverrideResolver {
        overrides: builtins::StaticResolver { hosts: args.resolve.into_iter().collect(), my_ip: args.my_ip },
        system: builtins::SystemResolver::default(),
    });
    let clock: Arc<dyn builtins::Clock> = match args.at {
        Some(at) => Arc::new(builtins::FixedClock(at)),
        None => Arc::new(builtins::SystemClock),
    };
    let tree = match args.engine {
        Engine::Tree => Some(pac::analyze(&script)?),
        Engine::Js => None,
    };
    let env = runtime::Environment { resolver: resolver.clone(), clock: clock.clone() };
    for url in &args.urls {
        let uri: hyper::Uri = url.parse()?;
        let host = uri.host().ok_or_else(|| format!("{url}: missing host"))?;
        let result = match &tree {
            Some(tree) => {
                let ctx = conditions::EvalContext { url, host, resolver: resolver.as_ref(), clock: clock.as_ref() };
                tree.evaluate(&ctx).map(|p| p.to_string()).unwrap_or_default()
            }
            None => runtime::find_proxy_once(&script, env.clone(), &forwarder::pac_url(&uri), host)?,
        };
        println!("{url}\t{result}");
    }
    Ok(())
}

async fn analyze(args: AnalyzeArgs) -> Result<(), BoxError> {
    use logic::ToJs;
    let connector = Connector::new(Duration::from_secs(10), false);
    let script = router::fetch(&args.pac, &connector).await?;
    let tree = pac::analyze(&script)?;
    match args.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&tree)?),
        Format::Js => println!("function FindProxyForURL(url, host) {{\n    {}\n}}", tree.to_js()),
        Format::Text => print!("{}", tree.pretty()),
    }
    Ok(())
}

async fn serve(args: ServeArgs) -> Result<(), BoxError> {
    let connector = Arc::new(Connector::new(Duration::from_secs(args.connect_timeout), args.upstream_insecure));

    let fixed = if args.upstream_proxy.is_empty() {
        None
    } else {
        Some(args.upstream_proxy.iter().map(|p| env_proxy::parse_proxy_url(p)).collect::<Result<Vec<_>, _>>()?)
    };
    let env = if args.no_env { env_proxy::EnvProxies::default() } else { env_proxy::EnvProxies::from_env()? };
    if !env.is_empty() {
        tracing::info!("environment proxies take precedence over the PAC script (use --no-env to ignore them)");
    }
    let pac = match &args.pac {
        Some(location) => {
            let source = PacSource::load(location, &connector, runtime::Environment::default(), args.workers).await?;
            tracing::info!("loaded PAC script from {location}");
            if args.pac_refresh > 0 {
                source.spawn_refresh(connector.clone(), Duration::from_secs(args.pac_refresh));
            }
            Some(source)
        }
        None => None,
    };

    let pac_script: Option<Box<dyn Fn() -> String + Send + Sync>> =
        pac.clone().map(|p| Box::new(move || p.script()) as Box<dyn Fn() -> String + Send + Sync>);
    let forwarder: Arc<dyn Forwarder> = Arc::new(RoutingForwarder::new(Router { fixed, env, pac }, connector));
    let state = Arc::new(State { forwarder, advertised: args.listen.to_string(), pac_script });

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
    if let Err(e) = http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await
    {
        tracing::debug!("connection error: {e}");
    }
}

async fn serve_plain(addr: SocketAddr, state: Arc<State>) -> Result<(), BoxError> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("HTTP proxy listening on {addr} (PAC for clients: http://{addr}/proxy.pac)");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(serve_connection(stream, state.clone()));
    }
}

async fn serve_tls(addr: SocketAddr, acceptor: TlsAcceptor, state: Arc<State>) -> Result<(), BoxError> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("HTTPS proxy listening on {addr}");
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
