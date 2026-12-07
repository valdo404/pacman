//! Data plane: opens connections to targets, directly or through upstream proxies.

use crate::proxy_types::ProxyType;
use rustls::pki_types::ServerName;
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

/// One way of reaching a target: directly or through a given proxy.
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub proxy: ProxyType,
    pub credentials: Option<Credentials>,
}

impl Route {
    pub fn direct() -> Self {
        Self { proxy: ProxyType::Direct, credentials: None }
    }

    pub fn new(proxy: ProxyType) -> Self {
        Self { proxy, credentials: None }
    }


    fn key(&self) -> String {
        self.proxy.to_string()
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.proxy)
    }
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

impl Connector {
    pub fn new(connect_timeout: Duration, insecure_upstream: bool) -> Self {
        let tls = Arc::new(client_tls_config(false));
        let upstream_tls = if insecure_upstream { Arc::new(client_tls_config(true)) } else { tls.clone() };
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

    /// Opens a stream to the proxy server itself.
    async fn open_proxy(&self, host: &str, port: u16, tls: bool) -> io::Result<BoxedIo> {
        let stream: BoxedIo = Box::new(self.tcp(host, port).await?);
        if tls {
            self.tls_with(&self.upstream_tls, stream, host).await
        } else {
            Ok(stream)
        }
    }

    /// Opens a raw byte stream to `host:port` through `route`.
    pub async fn tunnel(&self, route: &Route, host: &str, port: u16) -> io::Result<BoxedIo> {
        match &route.proxy {
            ProxyType::Direct => Ok(Box::new(self.tcp(host, port).await?)),
            ProxyType::Http { host: ph, port: pp } | ProxyType::Generic { host: ph, port: pp } => {
                let stream = self.open_proxy(ph, *pp, false).await?;
                http_connect(stream, host, port, route.credentials.as_ref()).await
            }
            ProxyType::Https { host: ph, port: pp } => {
                let stream = self.open_proxy(ph, *pp, true).await?;
                http_connect(stream, host, port, route.credentials.as_ref()).await
            }
            ProxyType::Socks5 { host: ph, port: pp } | ProxyType::Socks { host: ph, port: pp } => {
                let socket = self.tcp(ph, *pp).await?;
                let target = (host.trim_start_matches('[').trim_end_matches(']'), port);
                let stream = match &route.credentials {
                    Some(c) => {
                        tokio_socks::tcp::Socks5Stream::connect_with_password_and_socket(socket, target, &c.username, &c.password)
                            .await
                    }
                    None => tokio_socks::tcp::Socks5Stream::connect_with_socket(socket, target).await,
                }
                .map_err(socks_error)?;
                Ok(Box::new(stream))
            }
            ProxyType::Socks4 { host: ph, port: pp } => {
                let socket = self.tcp(ph, *pp).await?;
                let target = (host.trim_start_matches('[').trim_end_matches(']'), port);
                let stream = match &route.credentials {
                    Some(c) => tokio_socks::tcp::Socks4Stream::connect_with_userid_and_socket(socket, target, &c.username).await,
                    None => tokio_socks::tcp::Socks4Stream::connect_with_socket(socket, target).await,
                }
                .map_err(socks_error)?;
                Ok(Box::new(stream))
            }
            ProxyType::ProxyFallbackChain(_) => {
                Err(io::Error::new(io::ErrorKind::InvalidInput, "nested proxy chains are not supported"))
            }
        }
    }

    /// Opens a stream suitable for sending a plain HTTP request to `host:port`.
    pub async fn http_stream(&self, route: &Route, host: &str, port: u16, https: bool) -> io::Result<HttpStream> {
        match (&route.proxy, https) {
            (ProxyType::Http { host: ph, port: pp } | ProxyType::Generic { host: ph, port: pp }, false) => {
                Ok(HttpStream::Proxy(self.open_proxy(ph, *pp, false).await?, route.credentials.clone()))
            }
            (ProxyType::Https { host: ph, port: pp }, false) => {
                Ok(HttpStream::Proxy(self.open_proxy(ph, *pp, true).await?, route.credentials.clone()))
            }
            _ => {
                let stream = self.tunnel(route, host, port).await?;
                if https {
                    Ok(HttpStream::Origin(self.tls(stream, host).await?))
                } else {
                    Ok(HttpStream::Origin(stream))
                }
            }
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
        if route.proxy == ProxyType::Direct {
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

fn client_tls_config(insecure: bool) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let mut config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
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
            let provider = rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
            Self(provider.signature_verification_algorithms)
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
        let mut working = Route::new(ProxyType::Generic { host: "127.0.0.1".into(), port: proxy_port });
        working.credentials = Some(Credentials { username: "u".into(), password: "p".into() });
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
