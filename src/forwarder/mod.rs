//! Request forwarding: executes routing decisions for plain HTTP requests and tunnels.

use crate::router::{Decision, Router};
use crate::upstream::{BoxedIo, Connector, HttpStream, Route};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use std::error::Error;
use std::sync::Arc;

pub type BoxError = Box<dyn Error + Send + Sync>;
pub type Body = BoxBody<Bytes, hyper::Error>;

/// Behavior of a request forwarder.
#[async_trait::async_trait]
pub trait Forwarder: Send + Sync {
    /// Forwards a plain (absolute-form) HTTP request and returns the upstream response.
    async fn forward(&self, req: Request<Incoming>) -> Result<Response<Body>, BoxError>;

    /// Opens a byte stream to `host:port` for a `CONNECT` request.
    async fn connect(&self, host: &str, port: u16) -> Result<(BoxedIo, Route), BoxError>;

    /// Explains how a URL would be routed.
    async fn decide(&self, url: &Uri) -> Decision;
}

/// Forwarder driven by a [`Router`] (PAC script, environment, fixed upstream).
pub struct RoutingForwarder {
    router: Router,
    connector: Arc<Connector>,
}

impl RoutingForwarder {
    pub fn new(router: Router, connector: Arc<Connector>) -> Self {
        Self { router, connector }
    }
}

/// Target of a request: scheme, host and port.
pub fn target(uri: &Uri) -> Option<(String, String, u16)> {
    let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
    let host = uri.host()?.to_string();
    let default = match scheme.as_str() {
        "https" | "wss" => 443,
        "ftp" => 21,
        _ => 80,
    };
    Some((scheme, host, uri.port_u16().unwrap_or(default)))
}

/// The URL handed to `FindProxyForURL`. As browsers do, only the origin of `https` URLs is exposed.
pub fn pac_url(uri: &Uri) -> String {
    match uri.scheme_str() {
        Some("https") | Some("wss") => {
            format!("{}://{}/", uri.scheme_str().unwrap_or("https"), uri.authority().map(|a| a.as_str()).unwrap_or(""))
        }
        _ => uri.to_string(),
    }
}

const HOP_BY_HOP: [HeaderName; 7] = [
    header::CONNECTION,
    HeaderName::from_static("proxy-connection"),
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
];

/// Removes hop-by-hop headers. `Upgrade` is kept (with `Connection: upgrade`) when `upgrade` is set.
pub fn strip_hop_by_hop(headers: &mut HeaderMap, upgrade: bool) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .filter(|name| !(upgrade && name == header::UPGRADE))
        .collect();
    for name in listed.iter().chain(HOP_BY_HOP.iter()) {
        headers.remove(name);
    }
    headers.remove(header::TRANSFER_ENCODING);
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(header::UPGRADE);
    }
}

#[async_trait::async_trait]
impl Forwarder for RoutingForwarder {
    async fn forward(&self, mut req: Request<Incoming>) -> Result<Response<Body>, BoxError> {
        let (scheme, host, port) = target(req.uri()).ok_or("request without absolute URI")?;
        let https = match scheme.as_str() {
            "http" | "ws" => false,
            "https" | "wss" => true,
            other => return Err(format!("unsupported scheme {other}").into()),
        };
        let decision = self.router.decide(&pac_url(req.uri()), &scheme, &host, port).await;
        let (stream, route) = self.connector.http_stream_any(&decision.routes, &host, port, https).await?;
        tracing::info!("{} {} via {} ({:?})", req.method(), req.uri(), route, decision.origin);

        let upgrade = req.headers().contains_key(header::UPGRADE);
        let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let authority = req.uri().authority().map(|a| a.to_string()).unwrap_or_else(|| host.clone());
        let (mut parts, body) = req.into_parts();
        strip_hop_by_hop(&mut parts.headers, upgrade);
        if !parts.headers.contains_key(header::HOST) {
            parts.headers.insert(header::HOST, HeaderValue::from_str(&authority)?);
        }
        parts.version = http::Version::HTTP_11;

        let io = match stream {
            HttpStream::Origin(io) => {
                // origin-form: only path and query
                parts.uri = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").parse()?;
                io
            }
            HttpStream::Proxy(io, credentials) => {
                if let Some(c) = credentials {
                    parts.headers.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_str(&c.basic_header())?);
                }
                io
            }
        };

        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            if let Err(e) = connection.with_upgrades().await {
                tracing::debug!("upstream connection error: {e}");
            }
        });
        let mut response = sender.send_request(Request::from_parts(parts, body)).await?;

        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_upgrade) = client_upgrade {
                let server_upgrade = hyper::upgrade::on(&mut response);
                tokio::spawn(async move {
                    match tokio::try_join!(client_upgrade, server_upgrade) {
                        Ok((client, server)) => {
                            let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                        }
                        Err(e) => tracing::debug!("upgrade failed: {e}"),
                    }
                });
            }
            let (parts, body) = response.into_parts();
            return Ok(Response::from_parts(parts, body.boxed()));
        }

        let (mut parts, body) = response.into_parts();
        strip_hop_by_hop(&mut parts.headers, false);
        Ok(Response::from_parts(parts, body.boxed()))
    }

    async fn connect(&self, host: &str, port: u16) -> Result<(BoxedIo, Route), BoxError> {
        let url = if port == 443 { format!("https://{host}/") } else { format!("https://{host}:{port}/") };
        let decision = self.router.decide(&url, "https", host, port).await;
        let (stream, route) = self.connector.tunnel_any(&decision.routes, host, port).await?;
        tracing::info!("CONNECT {host}:{port} via {} ({:?})", route, decision.origin);
        Ok((stream, route))
    }

    async fn decide(&self, url: &Uri) -> Decision {
        match target(url) {
            Some((scheme, host, port)) => self.router.decide(&pac_url(url), &scheme, &host, port).await,
            None => Decision { routes: vec![Route::direct()], origin: crate::router::Origin::Default },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_by_hop_headers() {
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive, x-custom"));
        h.insert("x-custom", HeaderValue::from_static("1"));
        h.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        h.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_static("Basic xx"));
        h.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let mut plain = h.clone();
        strip_hop_by_hop(&mut plain, false);
        assert_eq!(plain.len(), 1);
        assert!(plain.contains_key(header::ACCEPT));
        strip_hop_by_hop(&mut h, true);
        assert_eq!(h.get(header::UPGRADE).unwrap(), "websocket");
        assert_eq!(h.get(header::CONNECTION).unwrap(), "upgrade");
    }

    #[test]
    fn urls() {
        let uri: Uri = "https://www.example.com:8443/secret?q=1".parse().unwrap();
        assert_eq!(pac_url(&uri), "https://www.example.com:8443/");
        assert_eq!(target(&uri), Some(("https".into(), "www.example.com".into(), 8443)));
        let uri: Uri = "http://www.example.com/a?b".parse().unwrap();
        assert_eq!(pac_url(&uri), "http://www.example.com/a?b");
        assert_eq!(target(&uri).unwrap().2, 80);
    }
}
