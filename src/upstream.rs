//! Data plane: opens connections to targets, directly or through upstream proxies.

use crate::proxy_types::ProxyType;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxedIo = Box<dyn Io>;

#[derive(Clone, PartialEq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("username", &self.username).finish_non_exhaustive()
    }
}

impl Credentials {
    pub fn basic_header(&self) -> String {
        format!("Basic {}", base64(format!("{}:{}", self.username, self.password).as_bytes()))
    }
}

/// One upstream proxy of a route.
#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub proxy: ProxyType,
    pub credentials: Option<Credentials>,
}

impl Hop {
    pub fn new(proxy: ProxyType, credentials: Option<Credentials>) -> Self {
        Self { proxy, credentials }
    }

    fn address(&self) -> io::Result<(&str, u16)> {
        match &self.proxy {
            ProxyType::Http { host, port }
            | ProxyType::Https { host, port }
            | ProxyType::Socks4 { host, port }
            | ProxyType::Socks4a { host, port }
            | ProxyType::Socks5 { host, port }
            | ProxyType::Socks { host, port }
            | ProxyType::Generic { host, port } => Ok((host, *port)),
            other => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{other} cannot be a hop"))),
        }
    }

    /// HTTP proxies can receive absolute-form requests.
    fn is_http(&self) -> bool {
        matches!(self.proxy, ProxyType::Http { .. } | ProxyType::Https { .. } | ProxyType::Generic { .. })
    }
}

impl fmt::Display for Hop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.proxy)
    }
}

/// One way of reaching a target: directly (no hop), through a proxy, or through
/// a chain of proxies (proxy of proxy), the first hop being the closest one.
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub hops: Vec<Hop>,
}

impl Route {
    pub fn direct() -> Self {
        Self { hops: Vec::new() }
    }

    pub fn new(proxy: ProxyType) -> Self {
        Self::with_credentials(proxy, None)
    }

    pub fn with_credentials(proxy: ProxyType, credentials: Option<Credentials>) -> Self {
        match proxy {
            ProxyType::Direct => Self::direct(),
            proxy => Self { hops: vec![Hop::new(proxy, credentials)] },
        }
    }

    /// A chain of proxies; `DIRECT` hops are meaningless and dropped.
    pub fn chain(hops: Vec<Hop>) -> Self {
        Self { hops: hops.into_iter().filter(|h| h.proxy != ProxyType::Direct).collect() }
    }

    pub fn is_direct(&self) -> bool {
        self.hops.is_empty()
    }

    fn key(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.hops.is_empty() {
            return f.write_str("DIRECT");
        }
        let hops: Vec<String> = self.hops.iter().map(Hop::to_string).collect();
        f.write_str(&hops.join(" > "))
    }
}

/// Parses `--upstream-proxy` values: a proxy URL, or a chain of them separated by `>`.
pub fn parse_route(value: &str, parse_hop: impl Fn(&str) -> Result<Route, String>) -> Result<Route, String> {
    let mut hops = Vec::new();
    for part in value.split('>') {
        hops.extend(parse_hop(part.trim())?.hops);
    }
    Ok(Route { hops })
}

/// How a plain HTTP request has to be written on a stream.
pub enum HttpStream {
    /// Talking to the origin server (directly or through a tunnel): origin-form request.
    Origin(BoxedIo),
    /// Talking to an HTTP proxy: absolute-form request, with optional credentials.
    Proxy(BoxedIo, Option<Credentials>),
}

pub struct Connector {
    tls: TlsConnector,
    upstream_tls: TlsConnector,
    connect_timeout: Duration,
    retry_after: Duration,
    /// Proxies that recently failed, with the time they failed.
    failures: Mutex<HashMap<String, Instant>>,
}

/// How HTTPS upstream proxies are authenticated.
#[derive(Debug, Clone, Default)]
pub struct UpstreamTls {
    /// Accept any certificate (`--upstream-insecure`).
    pub insecure: bool,
    /// Certificate authorities trusted for upstream proxies, on top of the system ones (`--upstream-ca`).
    pub ca: Vec<CertificateDer<'static>>,
}

impl Connector {
    pub fn new(connect_timeout: Duration, insecure_upstream: bool) -> Self {
        Self::with_upstream_tls(connect_timeout, UpstreamTls { insecure: insecure_upstream, ..Default::default() })
    }

    pub fn with_upstream_tls(connect_timeout: Duration, upstream: UpstreamTls) -> Self {
        let tls = Arc::new(client_tls_config(false, &[]));
        let upstream_tls = if upstream.insecure || !upstream.ca.is_empty() {
            Arc::new(client_tls_config(upstream.insecure, &upstream.ca))
        } else {
            tls.clone()
        };
        Self {
            tls: TlsConnector::from(tls),
            upstream_tls: TlsConnector::from(upstream_tls),
            connect_timeout,
            retry_after: Duration::from_secs(30),
            failures: Mutex::new(HashMap::new()),
        }
    }

    async fn tcp(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connection to {host}:{port} timed out")))??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    /// Wraps a stream in TLS, verifying `host`.
    pub async fn tls(&self, io: BoxedIo, host: &str) -> io::Result<BoxedIo> {
        self.tls_with(&self.tls, io, host).await
    }

    async fn tls_with(&self, connector: &TlsConnector, io: BoxedIo, host: &str) -> io::Result<BoxedIo> {
        let name = ServerName::try_from(host.trim_start_matches('[').trim_end_matches(']').to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Box::new(connector.connect(name, io).await?))
    }

    /// Opens a raw byte stream to `host:port` through `route`, hop by hop.
    pub async fn tunnel(&self, route: &Route, host: &str, port: u16) -> io::Result<BoxedIo> {
        let Some(first) = route.hops.first() else {
            return Ok(Box::new(self.tcp(host, port).await?));
        };
        let (first_host, first_port) = first.address()?;
        let mut stream: BoxedIo = Box::new(self.tcp(first_host, first_port).await.map_err(|e| in_hop(e, first))?);
        for (i, hop) in route.hops.iter().enumerate() {
            let (next_host, next_port) = match route.hops.get(i + 1) {
                Some(next) => next.address()?,
                None => (host, port),
            };
            stream = self.through(stream, hop, next_host, next_port).await.map_err(|e| in_hop(e, hop))?;
        }
        Ok(stream)
    }

    /// Asks the proxy at the other end of `stream` to connect to `host:port`.
    async fn through(&self, stream: BoxedIo, hop: &Hop, host: &str, port: u16) -> io::Result<BoxedIo> {
        let target = (host.trim_start_matches('[').trim_end_matches(']'), port);
        match &hop.proxy {
            ProxyType::Http { .. } | ProxyType::Generic { .. } => http_connect(stream, host, port, hop.credentials.as_ref()).await,
            ProxyType::Https { host: proxy_host, .. } => {
                let stream = self.tls_with(&self.upstream_tls, stream, proxy_host).await?;
                http_connect(stream, host, port, hop.credentials.as_ref()).await
            }
            ProxyType::Socks5 { .. } | ProxyType::Socks { .. } => {
                let stream = match &hop.credentials {
                    Some(c) => {
                        tokio_socks::tcp::Socks5Stream::connect_with_password_and_socket(stream, target, &c.username, &c.password).await
                    }
                    None => tokio_socks::tcp::Socks5Stream::connect_with_socket(stream, target).await,
                }
                .map_err(socks_error)?;
                Ok(Box::new(stream))
            }
            ProxyType::Socks4 { .. } | ProxyType::Socks4a { .. } => {
                // SOCKS4 carries an IPv4 address: the name is resolved here, as curl and browsers do.
                // SOCKS4a sends the name, for the proxy to resolve.
                let target: tokio_socks::TargetAddr<'_> = match hop.proxy {
                    ProxyType::Socks4 { .. } => tokio_socks::TargetAddr::Ip(resolve_ipv4(target.0, port).await?),
                    _ => tokio_socks::TargetAddr::Domain(target.0.into(), port),
                };
                let stream = match &hop.credentials {
                    Some(c) => tokio_socks::tcp::Socks4Stream::connect_with_userid_and_socket(stream, target, &c.username).await,
                    None => tokio_socks::tcp::Socks4Stream::connect_with_socket(stream, target).await,
                }
                .map_err(socks_error)?;
                Ok(Box::new(stream))
            }
            other => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{other} cannot be a hop"))),
        }
    }

    /// Opens a stream suitable for sending a plain HTTP request to `host:port`.
    ///
    /// When the last hop is an HTTP proxy, the request is sent to it in absolute form
    /// (reaching it through the previous hops); otherwise a tunnel to the target is used.
    pub async fn http_stream(&self, route: &Route, host: &str, port: u16, https: bool) -> io::Result<HttpStream> {
        if let (Some((last, before)), false) = (route.hops.split_last(), https) {
            if last.is_http() {
                let (proxy_host, proxy_port) = last.address()?;
                let mut stream = self.tunnel(&Route { hops: before.to_vec() }, proxy_host, proxy_port).await;
                if before.is_empty() {
                    stream = stream.map_err(|e| in_hop(e, last));
                }
                let mut stream = stream?;
                if let ProxyType::Https { .. } = last.proxy {
                    stream = self.tls_with(&self.upstream_tls, stream, proxy_host).await.map_err(|e| in_hop(e, last))?;
                }
                return Ok(HttpStream::Proxy(stream, last.credentials.clone()));
            }
        }
        let stream = self.tunnel(route, host, port).await?;
        if https {
            Ok(HttpStream::Origin(self.tls(stream, host).await?))
        } else {
            Ok(HttpStream::Origin(stream))
        }
    }

    /// Orders routes so that proxies which failed recently are tried last.
    fn ordered<'a>(&self, routes: &'a [Route]) -> Vec<&'a Route> {
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let is_down = |r: &Route| failures.get(&r.key()).is_some_and(|at| at.elapsed() < self.retry_after);
        let (up, down): (Vec<_>, Vec<_>) = routes.iter().partition(|r| !is_down(r));
        up.into_iter().chain(down).collect()
    }

    fn record(&self, route: &Route, ok: bool) {
        if route.is_direct() {
            return;
        }
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if ok {
            failures.remove(&route.key());
        } else {
            failures.insert(route.key(), Instant::now());
        }
    }

    /// Tries each route in order until a tunnel to `host:port` is established.
    pub async fn tunnel_any(&self, routes: &[Route], host: &str, port: u16) -> io::Result<(BoxedIo, Route)> {
        let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no route");
        for route in self.ordered(routes) {
            match self.tunnel(route, host, port).await {
                Ok(stream) => {
                    self.record(route, true);
                    return Ok((stream, route.clone()));
                }
                Err(e) => {
                    tracing::warn!("{host}:{port} via {route} failed: {e}");
                    self.record(route, false);
                    last_error = e;
                }
            }
        }
        Err(last_error)
    }

    /// Tries each route in order until a stream for a plain HTTP request is opened.
    pub async fn http_stream_any(&self, routes: &[Route], host: &str, port: u16, https: bool) -> io::Result<(HttpStream, Route)> {
        let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no route");
        for route in self.ordered(routes) {
            match self.http_stream(route, host, port, https).await {
                Ok(stream) => {
                    self.record(route, true);
                    return Ok((stream, route.clone()));
                }
                Err(e) => {
                    tracing::warn!("{host}:{port} via {route} failed: {e}");
                    self.record(route, false);
                    last_error = e;
                }
            }
        }
        Err(last_error)
    }
}

/// First IPv4 address of `host` (SOCKS4 has no room for IPv6 or names).
async fn resolve_ipv4(host: &str, port: u16) -> io::Result<std::net::SocketAddr> {
    tokio::net::lookup_host((host, port)).await?.find(std::net::SocketAddr::is_ipv4).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("{host} has no IPv4 address (SOCKS4 needs one; socks4a lets the proxy resolve)"))
    })
}

/// Tells which hop of a route failed.
fn in_hop(e: io::Error, hop: &Hop) -> io::Error {
    io::Error::new(e.kind(), format!("{hop}: {e}"))
}

fn socks_error(e: tokio_socks::Error) -> io::Error {
    match e {
        tokio_socks::Error::Io(e) => e,
        other => io::Error::new(io::ErrorKind::ConnectionRefused, other.to_string()),
    }
}

/// Performs an HTTP `CONNECT` handshake on a stream to a proxy.
pub async fn http_connect(mut stream: BoxedIo, host: &str, port: u16, credentials: Option<&Credentials>) -> io::Result<BoxedIo> {
    let authority = format!("{host}:{port}");
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(c) = credentials {
        request.push_str(&format!("Proxy-Authorization: {}\r\n", c.basic_header()));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    // Read the response head byte by byte so that no tunneled data is consumed.
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "proxy response header too large"));
        }
        if stream.read(&mut byte).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "proxy closed the connection during CONNECT"));
        }
        head.push(byte[0]);
    }
    let status_line = String::from_utf8_lossy(&head);
    let status_line = status_line.lines().next().unwrap_or_default();
    let status = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok());
    match status {
        Some(code) if (200..300).contains(&code) => Ok(stream),
        _ => Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("proxy refused CONNECT {authority}: {status_line}"))),
    }
}

/// The rustls backend, chosen explicitly: with several backends compiled in
/// (e.g. through dev-dependencies), rustls cannot pick one by itself.
pub fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// `rustls::ClientConfig::builder()` with [`crypto_provider`].
pub fn client_config_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(crypto_provider()).with_safe_default_protocol_versions().expect("default protocol versions")
}

fn client_tls_config(insecure: bool, extra_roots: &[CertificateDer<'static>]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for cert in extra_roots {
        if let Err(e) = roots.add(cert.clone()) {
            tracing::warn!("ignoring an upstream CA certificate: {e}");
        }
    }
    let mut config = client_config_builder().with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    if insecure {
        config.dangerous().set_certificate_verifier(Arc::new(danger::NoVerification::new()));
    }
    config
}

mod danger {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    /// Accepts any certificate. Only used for upstream proxies with `--upstream-insecure`.
    #[derive(Debug)]
    pub struct NoVerification(rustls::crypto::WebPkiSupportedAlgorithms);

    impl NoVerification {
        pub fn new() -> Self {
            Self(super::crypto_provider().signature_verification_algorithms)
        }
    }

    impl ServerCertVerifier for NoVerification {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn basic_auth() {
        let c = Credentials { username: "Aladdin".into(), password: "open sesame".into() };
        assert_eq!(c.basic_header(), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    #[test]
    fn routes() {
        let route = parse_route("http://u:p@a:3128 > socks5://b", crate::env_proxy::parse_proxy_url).unwrap();
        assert_eq!(route.to_string(), "HTTP a:3128 > SOCKS5 b:1080");
        assert_eq!(route.hops[0].credentials.as_ref().unwrap().username, "u");
        assert!(route.hops[1].credentials.is_none());
        assert!(parse_route("http://a>ftp://b", crate::env_proxy::parse_proxy_url).is_err());
        assert_eq!(Route::chain(vec![Hop::new(ProxyType::Direct, None)]), Route::direct());
        assert_eq!(Route::new(ProxyType::Direct).to_string(), "DIRECT");
        assert!(Hop::new(ProxyType::Direct, None).address().is_err());
    }

    async fn read_nul_terminated(socket: &mut TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            socket.read_exact(&mut byte).await.unwrap();
            if byte[0] == 0 {
                return out;
            }
            out.push(byte[0]);
        }
    }

    /// Accepts one SOCKS4 request, grants it, and returns the requested address and name (4a).
    async fn socks4_server() -> (u16, tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 8];
            socket.read_exact(&mut head).await.unwrap();
            let _user = read_nul_terminated(&mut socket).await;
            let name = if head[4..7] == [0, 0, 0] && head[7] != 0 { read_nul_terminated(&mut socket).await } else { Vec::new() };
            socket.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await.unwrap();
            (head[4..8].to_vec(), name)
        });
        (port, handle)
    }

    #[tokio::test]
    async fn socks4_resolves_locally_and_socks4a_does_not() {
        let connector = Connector::new(Duration::from_secs(2), false);
        let (port, server) = socks4_server().await;
        connector.tunnel(&Route::new(ProxyType::Socks4 { host: "127.0.0.1".into(), port }), "localhost", 80).await.unwrap();
        assert_eq!(server.await.unwrap(), (vec![127, 0, 0, 1], Vec::new()));

        let (port, server) = socks4_server().await;
        connector.tunnel(&Route::new(ProxyType::Socks4a { host: "127.0.0.1".into(), port }), "origin.lab", 80).await.unwrap();
        assert_eq!(server.await.unwrap(), (vec![0, 0, 0, 1], b"origin.lab".to_vec()));

        let (port, _server) = socks4_server().await;
        let route = Route::new(ProxyType::Socks4 { host: "127.0.0.1".into(), port });
        let error = connector.tunnel(&route, "no-such-host.invalid", 80).await.err().unwrap();
        assert!(error.to_string().starts_with("SOCKS4 127.0.0.1"), "{error}");
    }

    /// Minimal upstream HTTP proxy that only supports CONNECT, for tests.
    async fn connect_proxy() -> (u16, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                lines.push(line.trim_end().to_string());
            }
            let target = lines[0].split_whitespace().nth(1).unwrap().to_string();
            let mut socket = reader.into_inner();
            socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            let mut upstream = TcpStream::connect(target).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
            lines
        });
        (port, handle)
    }

    async fn echo_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = socket.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        port
    }

    #[tokio::test]
    async fn tunnel_through_http_proxy_with_failover() {
        let echo = echo_server().await;
        let (proxy_port, proxy) = connect_proxy().await;
        // a closed port to force a failover
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();

        let connector = Connector::new(Duration::from_secs(2), false);
        let working = Route::with_credentials(
            ProxyType::Generic { host: "127.0.0.1".into(), port: proxy_port },
            Some(Credentials { username: "u".into(), password: "p".into() }),
        );
        let routes = vec![Route::new(ProxyType::Http { host: "127.0.0.1".into(), port: dead }), working.clone()];

        let (mut stream, used) = connector.tunnel_any(&routes, "127.0.0.1", echo).await.unwrap();
        assert_eq!(used, working);
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        drop(stream);

        let lines = proxy.await.unwrap();
        assert_eq!(lines[0], format!("CONNECT 127.0.0.1:{echo} HTTP/1.1"));
        assert!(lines.iter().any(|l| l == "Proxy-Authorization: Basic dTpw"));

        // the dead proxy is now tried last
        let ordered = connector.ordered(&routes);
        assert_eq!(ordered[0], &working);
    }
}
