//! HTTP front: `/v1/ws` upgrade (`docs/protocol.md` §3.1) and `/healthz`.
//!
//! TLS is terminated by the reverse proxy in front (Caddy). The client IP is
//! the TCP peer, or the `X-Forwarded-For` entry added by a configured trusted
//! proxy; a header from anyone else is ignored so it cannot be used to dodge
//! per-IP limits.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rapport_protocol::MAX_MESSAGE_BYTES;
use tokio::net::TcpListener;

use crate::config::Config;
use crate::conn::{self, unix_now_s};
use crate::hub::Hub;
use crate::store::{Store, run_blocking};

/// WebSocket subprotocol (§3.1).
pub const SUBPROTOCOL: &str = "rapport.v1";

pub fn router(hub: Arc<Hub>) -> Router {
    Router::new()
        .route("/v1/ws", get(upgrade))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(hub)
}

/// The client address: walk `X-Forwarded-For` from the right while the hop
/// is a trusted proxy.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    if !trusted.contains(&peer) {
        return peer;
    }
    let hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let mut ip = peer;
    for hop in hops.into_iter().rev() {
        ip = hop;
        if !trusted.contains(&hop) {
            break;
        }
    }
    ip
}

async fn upgrade(
    State(hub): State<Arc<Hub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = client_ip(peer.ip(), &headers, &hub.config.trusted_proxies);
    let ws = ws.protocols([SUBPROTOCOL]);
    if ws.selected_protocol().is_none() {
        return (StatusCode::BAD_REQUEST, "subprotocol rapport.v1 required").into_response();
    }
    let Some(guard) = hub.admit(ip) else {
        tracing::info!(ip = %ip, "too many connections from this IP");
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            conn::serve(hub, socket, ip).await;
            drop(guard);
        })
}

/// Periodic housekeeping: session expiry, limiter pruning, old accept
/// records.
async fn housekeeping(hub: Arc<Hub>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut last_prune = Instant::now();
    loop {
        tick.tick().await;
        let now = Instant::now();
        hub.sweep(now);
        if now.duration_since(last_prune) >= Duration::from_secs(3600) {
            last_prune = now;
            let before = unix_now_s().saturating_sub(24 * 3600);
            if let Err(e) = run_blocking(&hub.store, move |s| s.prune_accepts(before)).await {
                tracing::error!(error = %e, "prune_accepts failed");
            }
        }
    }
}

/// Binds `listener` and serves until `shutdown` resolves.
pub async fn serve(
    config: Config,
    store: Arc<dyn Store>,
    listener: TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let hub = Arc::new(Hub::new(Arc::new(config), store));
    let keeper = tokio::spawn(housekeeping(Arc::clone(&hub)));
    let result = axum::serve(
        listener,
        router(hub).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await;
    keeper.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn forwarded_header_is_trusted_only_from_proxies() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 2.2.2.2"),
        );
        let proxy = ip("127.0.0.1");
        // Untrusted peer: header ignored.
        assert_eq!(client_ip(ip("9.9.9.9"), &h, &[proxy]), ip("9.9.9.9"));
        // Trusted proxy: rightmost hop it saw. "1.1.1.1" may be forged by
        // the client, so it is not used.
        assert_eq!(client_ip(proxy, &h, &[proxy]), ip("2.2.2.2"));
        // Chained trusted proxies are skipped.
        assert_eq!(client_ip(proxy, &h, &[proxy, ip("2.2.2.2")]), ip("1.1.1.1"));
        // No header from a proxy: the proxy itself.
        assert_eq!(client_ip(proxy, &HeaderMap::new(), &[proxy]), proxy);
    }
}
