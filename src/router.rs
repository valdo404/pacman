//! Control plane: decides how each request must be routed.
//!
//! Priority order: explicit `--upstream-proxy`, then `http_proxy` / `https_proxy` /
//! `no_proxy` environment variables, then the PAC script, then `DIRECT`.

use crate::engine::{self, EngineKind, Loaded};
use crate::env_proxy::EnvProxies;
use crate::grammar::Rulebook;
use crate::proxy_types::ProxyType;
use crate::runtime::Environment;
use crate::upstream::{Connector, HttpStream, Route};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, Uri};
use hyper_util::rt::TokioIo;
use std::error::Error;
use std::sync::{Arc, RwLock};
use std::time::Duration;

type BoxError = Box<dyn Error + Send + Sync>;

/// Where a routing decision came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Upstream,
    Environment,
    Pac,
    Default,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub routes: Vec<Route>,
    pub origin: Origin,
}

pub struct Router {
    pub fixed: Option<Vec<Route>>,
    pub env: EnvProxies,
    pub pac: Option<Arc<PacSource>>,
}

impl Router {
    pub async fn decide(&self, url: &str, scheme: &str, host: &str, port: u16) -> Decision {
        if let Some(routes) = &self.fixed {
            return Decision { routes: routes.clone(), origin: Origin::Upstream };
        }
        if let Some(route) = self.env.route_for(scheme, host, port) {
            return Decision { routes: vec![route], origin: Origin::Environment };
        }
        if let Some(pac) = &self.pac {
            match pac.find_proxy(url, host).await {
                Ok(proxies) => {
                    let routes = proxies.into_iter().map(Route::new).collect();
                    return Decision { routes, origin: Origin::Pac };
                }
                // Browsers fall back to a direct connection when the script fails.
                Err(e) => tracing::warn!("PAC evaluation failed for {url}: {e}; going DIRECT"),
            }
        }
        Decision { routes: vec![Route::direct()], origin: Origin::Default }
    }
}

/// A PAC script or a rulebook loaded from a file or a URL, optionally refreshed periodically.
pub struct PacSource {
    location: String,
    kind: EngineKind,
    env: Environment,
    workers: usize,
    /// Raw content (to detect changes) and the loaded engine.
    state: RwLock<(String, Arc<Loaded>)>,
}

impl PacSource {
    pub async fn load(
        location: &str,
        connector: &Connector,
        kind: EngineKind,
        env: Environment,
        workers: usize,
    ) -> Result<Arc<Self>, BoxError> {
        let content = fetch(location, connector).await?;
        let loaded = Arc::new(engine::load(&content, kind, env.clone(), workers)?);
        tracing::info!("loaded {location} ({} engine)", loaded.engine.name());
        Ok(Arc::new(Self { location: location.to_string(), kind, env, workers, state: RwLock::new((content, loaded)) }))
    }

    fn loaded(&self) -> Arc<Loaded> {
        self.state.read().unwrap_or_else(|e| e.into_inner()).1.clone()
    }

    /// PAC script for clients.
    pub fn script(&self) -> String {
        self.loaded().script.clone()
    }

    /// The rulebook, compiled on demand when the JavaScript engine is used.
    pub fn rulebook(&self) -> Result<Arc<Rulebook>, BoxError> {
        let loaded = self.loaded();
        match &loaded.rulebook {
            Some(book) => Ok(book.clone()),
            None => Ok(Arc::new(crate::analysis::compile(&loaded.script)?)),
        }
    }

    pub async fn find_proxy(&self, url: &str, host: &str) -> Result<Vec<ProxyType>, BoxError> {
        let loaded = self.loaded();
        loaded.engine.find_proxy(url, host).await
    }

    /// Reloads the source; keeps the current one if the new one cannot be loaded.
    pub async fn reload(&self, connector: &Connector) -> Result<bool, BoxError> {
        let content = fetch(&self.location, connector).await?;
        if content == self.state.read().unwrap_or_else(|e| e.into_inner()).0 {
            return Ok(false);
        }
        let loaded = Arc::new(engine::load(&content, self.kind, self.env.clone(), self.workers)?);
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = (content, loaded);
        Ok(true)
    }

    pub fn spawn_refresh(self: &Arc<Self>, connector: Arc<Connector>, every: Duration) {
        let source = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(every);
            interval.tick().await;
            loop {
                interval.tick().await;
                match source.reload(&connector).await {
                    Ok(true) => tracing::info!("reloaded PAC script from {}", source.location),
                    Ok(false) => tracing::debug!("PAC script {} unchanged", source.location),
                    Err(e) => tracing::warn!("cannot reload PAC script from {}: {e}", source.location),
                }
            }
        });
    }
}

const MAX_PAC_SIZE: usize = 8 * 1024 * 1024;

/// Reads a PAC script from a path, a `file://` URL or an `http(s)://` URL (fetched directly).
pub async fn fetch(location: &str, connector: &Connector) -> Result<String, BoxError> {
    if let Some(path) = location.strip_prefix("file://") {
        return Ok(tokio::fs::read_to_string(path).await?);
    }
    if !(location.starts_with("http://") || location.starts_with("https://")) {
        return Ok(tokio::fs::read_to_string(location).await?);
    }

    let mut uri: Uri = location.parse()?;
    for _ in 0..5 {
        let https = uri.scheme_str() == Some("https");
        let host = uri.host().ok_or("PAC URL without host")?.to_string();
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let HttpStream::Origin(io) = connector.http_stream(&Route::direct(), &host, port, https).await? else {
            unreachable!("direct routes always reach the origin");
        };
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(connection);

        let authority = uri.authority().map(|a| a.to_string()).unwrap_or(host);
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let request = Request::get(path)
            .header(hyper::header::HOST, authority)
            .header(hyper::header::USER_AGENT, concat!("pacman/", env!("CARGO_PKG_VERSION")))
            .header(hyper::header::ACCEPT, "application/x-ns-proxy-autoconfig, */*")
            .body(Empty::<Bytes>::new())?;
        let response = sender.send_request(request).await?;

        if response.status().is_redirection() {
            let location = response
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .ok_or("redirect without location")?;
            uri = resolve_redirect(&uri, location)?;
            continue;
        }
        if !response.status().is_success() {
            return Err(format!("GET {uri} returned {}", response.status()).into());
        }
        let body = Limited::new(response.into_body(), MAX_PAC_SIZE).collect().await?.to_bytes();
        return Ok(String::from_utf8_lossy(&body).into_owned());
    }
    Err("too many redirects".into())
}

fn resolve_redirect(base: &Uri, location: &str) -> Result<Uri, BoxError> {
    let target: Uri = location.parse()?;
    if target.scheme().is_some() {
        return Ok(target);
    }
    let mut parts = base.clone().into_parts();
    parts.path_and_query = Some(location.parse()?);
    Ok(Uri::from_parts(parts)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::{FixedClock, StaticResolver};
    use chrono::{FixedOffset, TimeZone};

    fn test_env() -> Environment {
        let tz = FixedOffset::east_opt(0).unwrap();
        Environment {
            resolver: Arc::new(StaticResolver::default()),
            clock: Arc::new(FixedClock(tz.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap())),
        }
    }

    #[tokio::test]
    async fn priorities() {
        let dir = std::env::temp_dir().join(format!("pacman-router-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("proxy.pac");
        std::fs::write(&path, r#"function FindProxyForURL(url, host) { return isPlainHostName(host) ? "DIRECT" : "PROXY pac.example:3128; DIRECT"; }"#).unwrap();

        let connector = Connector::new(Duration::from_secs(1), false);
        let pac = PacSource::load(path.to_str().unwrap(), &connector, EngineKind::Js, test_env(), 1).await.unwrap();
        assert!(pac.script().contains("isPlainHostName"));
        assert!(pac.rulebook().unwrap().is_static());
        let mut router = Router { fixed: None, env: EnvProxies::default(), pac: Some(pac) };

        let d = router.decide("http://www.example.com/", "http", "www.example.com", 80).await;
        assert_eq!(d.origin, Origin::Pac);
        assert_eq!(d.routes, vec![Route::new(ProxyType::Generic { host: "pac.example".into(), port: 3128 }), Route::direct()]);

        router.env = EnvProxies::from_lookup(|n| (n == "http_proxy").then(|| "http://env.example:8080".to_string())).unwrap();
        let d = router.decide("http://www.example.com/", "http", "www.example.com", 80).await;
        assert_eq!(d.origin, Origin::Environment);
        // https is not covered by http_proxy: back to the PAC script
        let d = router.decide("https://www.example.com/", "https", "www.example.com", 443).await;
        assert_eq!(d.origin, Origin::Pac);

        router.fixed = Some(vec![Route::direct()]);
        assert_eq!(router.decide("http://a/", "http", "a", 80).await.origin, Origin::Upstream);

        let router = Router { fixed: None, env: EnvProxies::default(), pac: None };
        assert_eq!(router.decide("http://a/", "http", "a", 80).await, Decision { routes: vec![Route::direct()], origin: Origin::Default });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn redirects() {
        let base: Uri = "http://wpad.corp/proxy.pac".parse().unwrap();
        assert_eq!(resolve_redirect(&base, "/v2/proxy.pac").unwrap(), "http://wpad.corp/v2/proxy.pac".parse::<Uri>().unwrap());
        assert_eq!(resolve_redirect(&base, "https://cdn.corp/p.pac").unwrap(), "https://cdn.corp/p.pac".parse::<Uri>().unwrap());
    }
}
