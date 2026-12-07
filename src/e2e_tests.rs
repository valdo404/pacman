//! End-to-end tests: a real pacman server between a client, upstream proxies and origin servers,
//! all on loopback ports.

use crate::engine::EngineKind;
use crate::env_proxy::EnvProxies;
use crate::forwarder::{Forwarder, RoutingForwarder};
use crate::handler::State;
use crate::router::{PacSource, Router};
use crate::runtime::Environment;
use crate::upstream::Connector;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

async fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// A port with nothing listening on it.
async fn dead_port() -> u16 {
    listener().await.1
}

/// HTTP origin answering with the request line and headers it received.
async fn origin() -> u16 {
    let (listener, port) = listener().await;
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let mut text = format!("{} {}\n", req.method(), req.uri());
                    for (name, value) in req.headers() {
                        text.push_str(&format!("{name}: {}\n", value.to_str().unwrap_or("?")));
                    }
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    text.push_str(&format!("body: {}\n", String::from_utf8_lossy(&body)));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("connection", "keep-alive, x-hop")
                            .header("x-hop", "1")
                            .body(Full::new(Bytes::from(text)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
            });
        }
    });
    port
}

/// Raw TCP echo server.
async fn echo() -> u16 {
    let (listener, port) = listener().await;
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = socket.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// Upstream HTTP proxy: tunnels CONNECT, relays absolute-form requests to the origin
/// (rewritten in origin-form), and reports every request head it receives.
async fn upstream_proxy() -> (u16, mpsc::UnboundedReceiver<Vec<String>>) {
    let (listener, port) = listener().await;
    let (heads, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let heads = heads.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                let mut lines = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    lines.push(line.trim_end().to_string());
                }
                let _ = heads.send(lines.clone());
                let mut parts = lines[0].split_whitespace();
                let (method, target) = (parts.next().unwrap().to_string(), parts.next().unwrap().to_string());
                let mut client = reader.into_inner();
                if method == "CONNECT" {
                    match TcpStream::connect(&target).await {
                        Ok(mut upstream) => {
                            client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                        Err(_) => client.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n").await.unwrap(),
                    }
                    return;
                }
                // absolute-form: http://host:port/path
                let uri: hyper::Uri = target.parse().unwrap();
                let mut upstream = TcpStream::connect(uri.authority().unwrap().as_str()).await.unwrap();
                let mut head = format!("{method} {} HTTP/1.1\r\n", uri.path_and_query().unwrap());
                for line in &lines[1..] {
                    if !line.to_ascii_lowercase().starts_with("proxy-") {
                        head.push_str(line);
                        head.push_str("\r\n");
                    }
                }
                head.push_str("x-via-upstream: yes\r\nconnection: close\r\n\r\n");
                upstream.write_all(head.as_bytes()).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (port, received)
}

struct Pacman {
    port: u16,
    _dir: TempDir,
}

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Starts pacman with `script` as PAC script (or rulebook).
async fn pacman(script: &str, kind: EngineKind) -> Pacman {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("pacman-e2e-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("proxy.pac");
    std::fs::write(&path, script).unwrap();

    let connector = Arc::new(Connector::new(Duration::from_secs(2), false));
    let pac = PacSource::load(path.to_str().unwrap(), &connector, kind, Environment::default(), 1).await.unwrap();
    let router = Router { fixed: None, env: EnvProxies::default(), pac: Some(pac.clone()) };
    let forwarder: Arc<dyn Forwarder> = Arc::new(RoutingForwarder::new(router, connector));
    let script_source = pac.clone();
    let rules_source = pac.clone();
    let state = Arc::new(State {
        forwarder,
        advertised: "127.0.0.1:3128".into(),
        pac_script: Some(Box::new(move || script_source.script())),
        rules: Some(Box::new(move || rules_source.rulebook().map(|b| b.to_json()).map_err(|e| e.to_string()))),
    });
    let (listener, port) = listener().await;
    tokio::spawn(crate::serve_listener(listener, state));
    Pacman { port, _dir: TempDir(dir) }
}

/// Sends one request to pacman and returns (status, headers, body).
async fn request(pacman: u16, req: Request<Empty<Bytes>>) -> (u16, hyper::HeaderMap, String) {
    let stream = TcpStream::connect(("127.0.0.1", pacman)).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection);
    let response = sender.send_request(req).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

async fn get(pacman: u16, uri: &str) -> (u16, hyper::HeaderMap, String) {
    request(pacman, Request::get(uri).body(Empty::new()).unwrap()).await
}

/// Opens a CONNECT tunnel through pacman; returns the status code and the stream.
async fn connect(pacman: u16, target: &str) -> (u16, TcpStream) {
    let mut stream = TcpStream::connect(("127.0.0.1", pacman)).await.unwrap();
    stream.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1, "connection closed");
        head.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&head).split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, stream)
}

async fn ping(stream: &mut TcpStream) -> Vec<u8> {
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await.unwrap().unwrap();
    buf.to_vec()
}

struct World {
    origin: u16,
    echo_direct: u16,
    echo_proxied: u16,
    proxy: u16,
    heads: mpsc::UnboundedReceiver<Vec<String>>,
    script: String,
}

/// Origin and echo servers, an upstream proxy, and a PAC script routing between them.
async fn world() -> World {
    let (origin, echo_direct, echo_proxied, dead) = (origin().await, echo().await, echo().await, dead_port().await);
    let (proxy, heads) = upstream_proxy().await;
    let script = format!(
        r#"
        var upstream = "PROXY 127.0.0.1:{dead}; PROXY 127.0.0.1:{proxy}";
        function FindProxyForURL(url, host) {{
            if (shExpMatch(url, "*/via-proxy/*") || url.indexOf(":{echo_proxied}/") >= 0) return upstream;
            if (shExpMatch(url, "*/broken/*")) return "PROXY 127.0.0.1:{dead}";
            return "DIRECT";
        }}"#
    );
    World { origin, echo_direct, echo_proxied, proxy, heads, script }
}

async fn plain_http(kind: EngineKind) {
    let mut w = world().await;
    let pacman = pacman(&w.script, kind).await;

    // DIRECT: origin-form request, hop-by-hop headers removed in both directions
    let req = Request::get(format!("http://127.0.0.1:{}/direct/page?q=1", w.origin))
        .header("connection", "keep-alive, x-custom")
        .header("x-custom", "drop me")
        .header("proxy-authorization", "Basic secret")
        .header("x-end-to-end", "keep me")
        .body(Empty::new())
        .unwrap();
    let (status, headers, body) = request(pacman.port, req).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.starts_with("GET /direct/page?q=1\n"), "{body}");
    assert!(body.contains(&format!("host: 127.0.0.1:{}\n", w.origin)), "{body}");
    assert!(body.contains("x-end-to-end: keep me"), "{body}");
    assert!(!body.contains("x-custom") && !body.contains("proxy-authorization"), "{body}");
    assert!(!headers.contains_key("x-hop"), "{headers:?}");

    // Through the upstream proxy (after failing over from a dead one): absolute-form request
    let (status, _, body) = get(pacman.port, &format!("http://127.0.0.1:{}/via-proxy/x", w.origin)).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("x-via-upstream: yes"), "{body}");
    let head = w.heads.recv().await.unwrap();
    assert_eq!(head[0], format!("GET http://127.0.0.1:{}/via-proxy/x HTTP/1.1", w.origin));

    // Every proxy fails: 502
    let (status, _, body) = get(pacman.port, &format!("http://127.0.0.1:{}/broken/x", w.origin)).await;
    assert_eq!(status, 502, "{body}");
}

async fn tunnels(kind: EngineKind) {
    let mut w = world().await;
    let pacman = pacman(&w.script, kind).await;

    let (status, mut stream) = connect(pacman.port, &format!("127.0.0.1:{}", w.echo_direct)).await;
    assert_eq!(status, 200);
    assert_eq!(ping(&mut stream).await, b"ping");

    let (status, mut stream) = connect(pacman.port, &format!("127.0.0.1:{}", w.echo_proxied)).await;
    assert_eq!(status, 200);
    assert_eq!(ping(&mut stream).await, b"ping");
    let head = w.heads.recv().await.unwrap();
    assert_eq!(head[0], format!("CONNECT 127.0.0.1:{} HTTP/1.1", w.echo_proxied));

    // the target is down: the client gets a 502 instead of a dead tunnel
    let (status, _) = connect(pacman.port, &format!("127.0.0.1:{}", dead_port().await)).await;
    assert_eq!(status, 502);
}

#[tokio::test]
async fn plain_http_js() {
    plain_http(EngineKind::Js).await;
}

#[tokio::test]
async fn plain_http_tree() {
    plain_http(EngineKind::Tree).await;
}

#[tokio::test]
async fn tunnels_js() {
    tunnels(EngineKind::Js).await;
}

#[tokio::test]
async fn tunnels_tree() {
    tunnels(EngineKind::Tree).await;
}

#[tokio::test]
async fn rulebook_server() {
    let w = world().await;
    let book = crate::analysis::compile(&w.script).unwrap();
    assert!(book.is_static());
    let pacman = pacman(&book.to_json(), EngineKind::Js).await;
    let (status, mut stream) = connect(pacman.port, &format!("127.0.0.1:{}", w.echo_proxied)).await;
    assert_eq!(status, 200);
    assert_eq!(ping(&mut stream).await, b"ping");
    let (status, _, body) = get(pacman.port, &format!("http://127.0.0.1:{}/direct/", w.origin)).await;
    assert_eq!((status, body.lines().next().unwrap()), (200, "GET /direct/"));
}

#[tokio::test]
async fn local_endpoints() {
    let w = world().await;
    let pacman = pacman(&w.script, EngineKind::Js).await;

    assert_eq!(get(pacman.port, "/health").await.2, "OK\n");
    let (status, _, body) =
        request(pacman.port, Request::get("/proxy.pac").header("host", "proxy.lan:3128").body(Empty::new()).unwrap()).await;
    assert_eq!(status, 200);
    assert!(body.contains(r#"return "PROXY proxy.lan:3128";"#), "{body}");
    assert_eq!(get(pacman.port, "/pac").await.2, w.script);

    let (status, headers, rules) = get(pacman.port, "/rules").await;
    assert_eq!(status, 200);
    assert_eq!(headers["content-type"], "application/json");
    assert!(crate::grammar::Rulebook::from_json(&rules).unwrap().is_static());

    let url = format!("http%3A%2F%2F127.0.0.1%3A{}%2Fvia-proxy%2Fa", w.origin);
    let (status, _, body) = get(pacman.port, &format!("/decision?url={url}")).await;
    assert_eq!(status, 200);
    let decision: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(decision["origin"], "pac");
    assert_eq!(decision["routes"][1], format!("PROXY 127.0.0.1:{}", w.proxy));

    assert_eq!(get(pacman.port, "/decision").await.0, 400);
    assert_eq!(get(pacman.port, "/nothing").await.0, 404);
}

#[tokio::test]
async fn websocket_upgrade_is_relayed() {
    // origin accepting any upgrade, then echoing
    let (listener, origin) = listener().await;
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
            tokio::spawn(async move {
                let upgraded = hyper::upgrade::on(&mut req).await.unwrap();
                let mut io = TokioIo::new(upgraded);
                let mut buf = [0u8; 4];
                io.read_exact(&mut buf).await.unwrap();
                io.write_all(&buf).await.unwrap();
            });
            Ok::<_, Infallible>(
                Response::builder()
                    .status(101)
                    .header("connection", "upgrade")
                    .header("upgrade", "websocket")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
        });
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).with_upgrades().await;
    });
    let pacman = pacman("function FindProxyForURL(u, h) { return 'DIRECT'; }", EngineKind::Js).await;

    let mut stream = TcpStream::connect(("127.0.0.1", pacman.port)).await.unwrap();
    let head = format!(
        "GET http://127.0.0.1:{origin}/ws HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        response.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 101"), "{}", String::from_utf8_lossy(&response));
    assert_eq!(ping(&mut stream).await, b"ping");
}

#[tokio::test]
async fn tls_listener() {
    let dir = std::env::temp_dir().join(format!("pacman-e2e-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let config = crate::config::create_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();

    let connector = Arc::new(Connector::new(Duration::from_secs(2), false));
    let router = Router { fixed: None, env: EnvProxies::default(), pac: None };
    let state = Arc::new(State {
        forwarder: Arc::new(RoutingForwarder::new(router, connector)),
        advertised: "localhost".into(),
        pac_script: None,
        rules: None,
    });
    let (listener, port) = listener().await;
    tokio::spawn(crate::serve_tls_listener(listener, tokio_rustls::TlsAcceptor::from(Arc::new(config)), state));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = crate::upstream::client_config_builder().with_root_certificates(roots).with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(connection);
    let response = sender.send_request(Request::get("/pac").body(Empty::<Bytes>::new()).unwrap()).await.unwrap();
    assert_eq!(response.status(), 404); // no PAC script loaded

    // a client that does not speak TLS is dropped without bringing the listener down
    let mut plain = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut buf)).await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());
}

#[tokio::test]
async fn proxy_chains() {
    let (origin, echo) = (origin().await, echo().await);
    let ((first, mut first_heads), (second, mut second_heads)) = (upstream_proxy().await, upstream_proxy().await);
    let rulebook = format!(
        r#"{{"version":1,"decision":{{"node":"return","routes":[
            {{"type":"chain","hops":[{{"kind":"proxy","host":"127.0.0.1","port":{first}}},{{"kind":"http","host":"127.0.0.1","port":{second}}}]}}]}}}}"#
    );
    let pacman = pacman(&rulebook, EngineKind::Js).await;

    // plain HTTP: the second proxy, reached through the first one, gets the absolute-form request
    let (status, _, body) = get(pacman.port, &format!("http://127.0.0.1:{origin}/chained/")).await;
    assert_eq!((status, body.lines().next().unwrap()), (200, "GET /chained/"));
    assert!(body.contains("x-via-upstream: yes"));
    assert_eq!(first_heads.recv().await.unwrap()[0], format!("CONNECT 127.0.0.1:{second} HTTP/1.1"));
    assert_eq!(second_heads.recv().await.unwrap()[0], format!("GET http://127.0.0.1:{origin}/chained/ HTTP/1.1"));

    // CONNECT: one tunnel inside the other
    let (status, mut stream) = connect(pacman.port, &format!("127.0.0.1:{echo}")).await;
    assert_eq!(status, 200);
    assert_eq!(ping(&mut stream).await, b"ping");
    assert_eq!(first_heads.recv().await.unwrap()[0], format!("CONNECT 127.0.0.1:{second} HTTP/1.1"));
    assert_eq!(second_heads.recv().await.unwrap()[0], format!("CONNECT 127.0.0.1:{echo} HTTP/1.1"));

    let decision = get(pacman.port, &format!("/decision?url=http://127.0.0.1:{origin}/")).await.2;
    assert!(decision.contains(&format!("PROXY 127.0.0.1:{first} > HTTP 127.0.0.1:{second}")), "{decision}");
}
