//! Inbound side: accepts proxy requests and dispatches them to a [`Forwarder`].

use crate::forwarder::{Body, Forwarder};
use crate::tunnel::tunnel;
use bytes::Bytes;
use http::header;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode, Uri};
use std::convert::Infallible;
use std::sync::Arc;

pub struct State {
    pub forwarder: Arc<dyn Forwarder>,
    /// Address advertised in the generated `/proxy.pac` when the request has no `Host` header.
    pub advertised: String,
    /// Original PAC script, served at `/pac` when available.
    pub pac_script: Option<Box<dyn Fn() -> String + Send + Sync>>,
    /// Rulebook (JSON) of the loaded PAC script.
    pub rules: Option<Box<dyn Fn() -> Result<String, String> + Send + Sync>>,
}

fn full(status: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Full::new(body.into()).map_err(|never| match never {}).boxed())
        .expect("static response")
}

fn text(status: StatusCode, body: impl Into<String>) -> Response<Body> {
    let mut body = body.into();
    body.push('\n');
    full(status, "text/plain; charset=utf-8", body)
}

pub async fn handle_request(req: Request<Incoming>, state: Arc<State>) -> Result<Response<Body>, Infallible> {
    tracing::debug!("{} {} {:?}", req.method(), req.uri(), req.version());
    let response = if req.method() == Method::CONNECT {
        handle_connect(req, state).await
    } else if req.uri().authority().is_none() {
        handle_local(req, &state).await
    } else {
        match state.forwarder.forward(req).await {
            Ok(response) => response,
            Err(e) => {
                tracing::warn!("forwarding failed: {e}");
                text(StatusCode::BAD_GATEWAY, format!("pacman: {e}"))
            }
        }
    };
    Ok(response)
}

async fn handle_connect(req: Request<Incoming>, state: Arc<State>) -> Response<Body> {
    let Some((host, port)) = req.uri().authority().map(|a| (a.host().to_string(), a.port_u16().unwrap_or(443))) else {
        return text(StatusCode::BAD_REQUEST, "CONNECT requires host:port");
    };
    // Establish the upstream side first, so that failures are reported to the client.
    let (upstream, _) = match state.forwarder.connect(&host, port).await {
        Ok(connected) => connected,
        Err(e) => {
            tracing::warn!("CONNECT {host}:{port} failed: {e}");
            return text(StatusCode::BAD_GATEWAY, format!("pacman: {e}"));
        }
    };
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Err(e) = tunnel(upgraded, upstream, &format!("{host}:{port}")).await {
                    tracing::debug!("tunnel to {host}:{port} closed with error: {e}");
                }
            }
            Err(e) => tracing::warn!("upgrade error: {e}"),
        }
    });
    Response::new(http_body_util::Empty::new().map_err(|never| match never {}).boxed())
}

/// Requests addressed to pacman itself.
async fn handle_local(req: Request<Incoming>, state: &State) -> Response<Body> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| state.advertised.clone());
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") => text(StatusCode::OK, "OK"),
        (&Method::GET, "/proxy.pac" | "/wpad.dat") => full(
            StatusCode::OK,
            "application/x-ns-proxy-autoconfig",
            format!("function FindProxyForURL(url, host) {{\n    return \"PROXY {host}\";\n}}\n"),
        ),
        (&Method::GET, "/pac") => match &state.pac_script {
            Some(script) => full(StatusCode::OK, "application/x-ns-proxy-autoconfig", script()),
            None => text(StatusCode::NOT_FOUND, "no PAC script loaded"),
        },
        (&Method::GET, "/rules") => match &state.rules {
            Some(rules) => match rules() {
                Ok(json) => full(StatusCode::OK, "application/json", json),
                Err(e) => text(StatusCode::UNPROCESSABLE_ENTITY, &format!("cannot compile the PAC script: {e}")),
            },
            None => text(StatusCode::NOT_FOUND, "no PAC script loaded"),
        },
        (&Method::GET, "/decision") => {
            let url = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("url=")))
                .map(percent_decode);
            match url.as_deref().map(str::parse::<Uri>) {
                Some(Ok(url)) if url.host().is_some() => {
                    let decision = state.forwarder.decide(&url).await;
                    let routes: Vec<String> = decision.routes.iter().map(|r| r.to_string()).collect();
                    let body = serde_json::json!({ "url": url.to_string(), "origin": decision.origin, "routes": routes });
                    full(StatusCode::OK, "application/json", body.to_string())
                }
                _ => text(StatusCode::BAD_REQUEST, "usage: /decision?url=<absolute url>"),
            }
        }
        _ => text(StatusCode::NOT_FOUND, "pacman is a proxy: use it with absolute URLs or CONNECT"),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                Some(b) => {
                    out.push(b);
                    i += 3;
                    continue;
                }
                None => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
