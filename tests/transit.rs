//! Transit tests: real traffic through the `pacman` binary and real proxies running in containers.
//!
//! Topology (one Docker network per run):
//!
//! ```text
//!   test ──► pacman ──► squid1 (published) ──► squid2 ──► socks (user u / password p) ──► web
//!                 └───────────────────────────────────────────────────────────────────► web (published)
//! ```
//!
//! Only `squid1` and `web` are published on the host: reaching `squid2`, `socks` or the
//! web server by its container name proves that the traffic went through the chain.
//! `web` also serves the PAC scripts and rulebooks that pacman loads.
//!
//! The tests are skipped when Docker is not available, unless `PACMAN_REQUIRE_DOCKER=1`.

use std::net::TcpListener as StdListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use testcontainers::core::{CmdWaitFor, ExecCommand, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SQUID: (&str, &str) = ("ubuntu/squid", "latest");
const SOCKS: (&str, &str) = ("serjs/go-socks5-proxy", "latest");

fn docker_available() -> bool {
    let available = Command::new("docker").arg("info").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    if !available && std::env::var("PACMAN_REQUIRE_DOCKER").is_ok_and(|v| v == "1") {
        panic!("PACMAN_REQUIRE_DOCKER=1 but Docker is not available");
    }
    if !available {
        eprintln!("Docker is not available: transit tests skipped");
    }
    available
}

struct Lab {
    squid1_port: u16,
    web_port: u16,
    names: Names,
    web: ContainerAsync<GenericImage>,
    _proxies: Vec<ContainerAsync<GenericImage>>,
}

#[derive(Clone)]
struct Names {
    squid1: String,
    squid2: String,
    socks: String,
    web: String,
}

impl Lab {
    async fn start() -> Lab {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let id = format!("{}-{}", std::process::id(), nanos % 100_000);
        let network = format!("pacman-transit-{id}");
        let names = Names {
            squid1: format!("squid1-{id}"),
            squid2: format!("squid2-{id}"),
            socks: format!("socks-{id}"),
            web: format!("web-{id}"),
        };
        let squid = |name: &str| {
            GenericImage::new(SQUID.0, SQUID.1)
                .with_exposed_port(3128.tcp())
                .with_wait_for(WaitFor::message_on_stdout("Accepting HTTP Socket connections"))
                .with_network(&network)
                .with_container_name(name)
                .with_copy_to("/etc/squid/squid.conf", include_bytes!("transit/squid.conf").to_vec())
        };
        let socks = GenericImage::new(SOCKS.0, SOCKS.1)
            .with_wait_for(WaitFor::message_on_stderr("Start listening proxy service"))
            .with_network(&network)
            .with_container_name(&names.socks)
            .with_env_var("PROXY_USER", "u")
            .with_env_var("PROXY_PASSWORD", "p");
        let web = GenericImage::new(SQUID.0, SQUID.1)
            .with_entrypoint("perl")
            .with_exposed_port(80.tcp())
            .with_wait_for(WaitFor::message_on_stderr("web server listening"))
            .with_network(&network)
            .with_container_name(&names.web)
            .with_env_var("PEERS", format!("{} {} {}", names.squid1, names.squid2, names.socks))
            .with_copy_to("/web.pl", include_bytes!("transit/web.pl").to_vec())
            .with_copy_to("/www/.keep", Vec::new())
            .with_cmd(["/web.pl", "80", "/www", "web"]);

        let (squid1, squid2, socks, web) =
            tokio::try_join!(squid(&names.squid1).start(), squid(&names.squid2).start(), socks.start(), web.start())
                .expect("cannot start the containers");
        let squid1_port = squid1.get_host_port_ipv4(3128.tcp()).await.unwrap();
        let web_port = web.get_host_port_ipv4(80.tcp()).await.unwrap();
        Lab { squid1_port, web_port, names, web, _proxies: vec![squid1, squid2, socks] }
    }

    /// Writes a file served by the web container.
    async fn publish(&self, path: &str, content: &str) {
        let write = ExecCommand::new(["perl", "-e", "open(F, '>', $ARGV[0]) or die; print F $ARGV[1]", &format!("/www/{path}"), content])
            .with_cmd_ready_condition(CmdWaitFor::exit_code(0));
        self.web.exec(write).await.unwrap_or_else(|e| panic!("cannot write {path}: {e}"));
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}/{path}", self.web_port)
    }
}

/// The pacman binary, killed on drop.
struct Pacman {
    port: u16,
    child: Child,
}

impl Drop for Pacman {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn pacman(args: &[&str], env: &[(&str, &str)]) -> Pacman {
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_pacman"))
        .arg("serve")
        .args(["--listen", &format!("127.0.0.1:{port}"), "--no-env", "--connect-timeout", "5"])
        .args(args)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .env("RUST_LOG", "pacman=debug")
        .envs(env.iter().copied())
        .spawn()
        .expect("cannot start pacman");
    let pacman = Pacman { port, child };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok((200, _)) = try_request(port, "GET /health HTTP/1.1\r\nHost: pacman\r\nConnection: close\r\n\r\n").await {
            return pacman;
        }
        assert!(Instant::now() < deadline, "pacman did not start: {args:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn try_request(port: u16, request: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut response)).await??;
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = response.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((status, body))
}

/// Plain HTTP request through pacman (absolute form).
async fn get(pacman: &Pacman, url: &str) -> (u16, String) {
    let authority = url.split('/').nth(2).unwrap();
    try_request(pacman.port, &format!("GET {url} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")).await.unwrap()
}

/// pacman's own endpoints.
async fn local(pacman: &Pacman, path: &str) -> (u16, String) {
    try_request(pacman.port, &format!("GET {path} HTTP/1.1\r\nHost: pacman\r\nConnection: close\r\n\r\n")).await.unwrap()
}

/// CONNECT through pacman, then an HTTP request to `/echo` inside the tunnel.
async fn tunnel(pacman: &Pacman, target: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", pacman.port)).await.unwrap();
    stream.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let status: u16 = String::from_utf8_lossy(&head).split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if status != 200 {
        return (status, String::new());
    }
    stream.write_all(format!("GET /echo/tunnel HTTP/1.0\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut response)).await.unwrap().unwrap();
    (status, String::from_utf8_lossy(&response).into_owned())
}

fn header<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    body.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

/// PAC script: local targets direct, `/failover/` through a dead proxy then squid1, everything else through squid1.
fn pac_script(lab: &Lab, dead: u16) -> String {
    format!(
        r#"function FindProxyForURL(url, host) {{
    if (host == "127.0.0.1") return "DIRECT";
    if (shExpMatch(url, "*/failover/*")) return "PROXY 127.0.0.1:{dead}; PROXY 127.0.0.1:{squid1}";
    return "PROXY 127.0.0.1:{squid1}";
}}
"#,
        squid1 = lab.squid1_port
    )
}

/// Rulebook (JSON grammar) with proxy chains, which PAC scripts cannot express.
fn chain_rulebook(lab: &Lab) -> String {
    let Names { squid2, socks, .. } = &lab.names;
    let squid1 = format!(r#"{{"kind":"proxy","host":"127.0.0.1","port":{}}}"#, lab.squid1_port);
    let squid2 = format!(r#"{{"kind":"http","host":"{squid2}","port":3128}}"#);
    let socks = format!(r#"{{"kind":"socks5","host":"{socks}","port":1080,"auth":"lab"}}"#);
    format!(
        r#"{{"version":1,"decision":{{"node":"if",
            "condition":{{"op":"matches","subject":"url","pattern":"*/two/*"}},
            "then":{{"node":"return","routes":[{{"type":"chain","hops":[{squid1},{squid2}]}}]}},
            "else":{{"node":"if","condition":{{"op":"equals","subject":"host","value":"127.0.0.1"}},
                "then":{{"node":"return","routes":[{{"type":"direct"}}]}},
                "else":{{"node":"return","routes":[{{"type":"chain","hops":[{squid1},{squid2},{socks}]}}]}}}}}}}}"#
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn transit() {
    if !docker_available() {
        return;
    }
    let lab = Lab::start().await;
    let dead = free_port();
    lab.publish("proxy.pac", &pac_script(&lab, dead)).await;
    lab.publish("chains.json", &chain_rulebook(&lab)).await;
    let web = lab.names.web.clone();

    // PAC served by the web container, both engines
    for engine in ["js", "tree"] {
        let pacman = pacman(&["--pac", &lab.url("proxy.pac"), "--engine", engine], &[]).await;
        let (status, served) = local(&pacman, "/pac").await;
        assert_eq!(status, 200, "{engine}");
        assert!(served.contains(&format!("PROXY 127.0.0.1:{}", lab.squid1_port)), "{engine}: {served}");

        // DIRECT
        let (status, body) = get(&pacman, &lab.url("echo/direct")).await;
        assert_eq!(status, 200, "{engine}: {body}");
        assert!(header(&body, "via").is_none(), "{engine}: {body}");

        // through squid1: the container name is only resolvable by squid
        let (status, body) = get(&pacman, &format!("http://{web}/echo/proxied")).await;
        assert_eq!(status, 200, "{engine}: {body}");
        assert_eq!(header(&body, "peer"), Some(lab.names.squid1.as_str()), "{engine}: {body}");
        assert!(header(&body, "via").is_some_and(|v| v.contains("squid")), "{engine}: {body}");

        // failover: the dead proxy is skipped
        let (status, body) = get(&pacman, &format!("http://{web}/failover/echo")).await;
        assert_eq!((status, header(&body, "peer")), (200, Some(lab.names.squid1.as_str())), "{engine}: {body}");

        // CONNECT through squid1
        let (status, body) = tunnel(&pacman, &format!("{web}:80")).await;
        assert_eq!(status, 200, "{engine}");
        assert_eq!(header(&body, "peer"), Some(lab.names.squid1.as_str()), "{engine}: {body}");
        assert!(header(&body, "via").is_none(), "a tunnel must not be rewritten: {body}");

        // unknown host: squid answers with an error, pacman relays it
        let (status, _) = get(&pacman, "http://no-such-host.invalid/").await;
        assert!(status >= 500, "{engine}: {status}");
    }

    // proxy chains from a rulebook served by the web container
    let pacman_chains = pacman(&["--pac", &lab.url("chains.json")], &[("PACMAN_AUTH_LAB", "u:p")]).await;
    let (status, decision) = local(&pacman_chains, &format!("/decision?url=http://{web}/")).await;
    assert_eq!(status, 200);
    assert!(decision.contains(&format!("> SOCKS5 {}:1080", lab.names.socks)), "{decision}");

    // squid1 > squid2, plain HTTP: squid2, reached through a tunnel in squid1, forwards the request
    let (status, body) = get(&pacman_chains, &format!("http://{web}/two/echo")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(header(&body, "peer"), Some(lab.names.squid2.as_str()), "{body}");
    assert!(header(&body, "x-forwarded-for").is_some(), "{body}");

    // squid1 > squid2 > socks (with credentials), plain HTTP and CONNECT
    let (status, body) = get(&pacman_chains, &format!("http://{web}/three/echo")).await;
    assert_eq!((status, header(&body, "peer")), (200, Some(lab.names.socks.as_str())), "{body}");
    assert!(header(&body, "via").is_none(), "the request must arrive through the SOCKS tunnel: {body}");
    let (status, body) = tunnel(&pacman_chains, &format!("{web}:80")).await;
    assert_eq!((status, header(&body, "peer")), (200, Some(lab.names.socks.as_str())), "{body}");

    // DIRECT branch of the rulebook
    let (status, body) = get(&pacman_chains, &lab.url("echo/direct")).await;
    assert_eq!((status, header(&body, "via")), (200, None), "{body}");

    // wrong credentials for the last hop: the chain fails, and pacman says so
    let pacman_wrong = pacman(&["--pac", &lab.url("chains.json")], &[("PACMAN_AUTH_LAB", "u:wrong")]).await;
    let (status, _) = tunnel(&pacman_wrong, &format!("{web}:80")).await;
    assert_eq!(status, 502);
    let (status, body) = get(&pacman_wrong, &format!("http://{web}/three/echo")).await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("SOCKS5"), "the failing hop is reported: {body}");

    // fixed upstream chain from the command line
    let chain = format!("http://127.0.0.1:{}>http://{}:3128", lab.squid1_port, lab.names.squid2);
    let pacman_cli = pacman(&["--upstream-proxy", &chain], &[]).await;
    let (status, body) = tunnel(&pacman_cli, &format!("{web}:80")).await;
    assert_eq!((status, header(&body, "peer")), (200, Some(lab.names.squid2.as_str())), "{body}");

    // PAC refresh: the script is changed on the server, pacman follows
    lab.publish("refresh.pac", r#"function FindProxyForURL(u, h) { return "DIRECT"; }"#).await;
    let pacman_refresh = pacman(&["--pac", &lab.url("refresh.pac"), "--pac-refresh", "1"], &[]).await;
    const DECISION: &str = "/decision?url=http://example.com/";
    assert!(local(&pacman_refresh, DECISION).await.1.contains("DIRECT"));
    lab.publish("refresh.pac", &format!(r#"function FindProxyForURL(u, h) {{ return "PROXY 127.0.0.1:{}"; }}"#, lab.squid1_port)).await;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (_, body) = local(&pacman_refresh, DECISION).await;
        if body.contains(&format!("PROXY 127.0.0.1:{}", lab.squid1_port)) {
            break;
        }
        assert!(Instant::now() < deadline, "the PAC script was not reloaded: {body}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (status, body) = get(&pacman_refresh, &format!("http://{web}/echo/refreshed")).await;
    assert_eq!((status, header(&body, "peer")), (200, Some(lab.names.squid1.as_str())), "{body}");
}
