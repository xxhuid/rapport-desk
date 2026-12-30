//! Signaling addresses (`docs/stage2-agent-design.md` §5.1): `wss://` only,
//! except plain `ws://` to this computer for development.

use std::net::IpAddr;

use tokio_tungstenite::tungstenite::http::Uri;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    url: String,
    host: String,
    port: u16,
    tls: bool,
}

impl Endpoint {
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// Without the brackets of an IPv6 address.
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn is_tls(&self) -> bool {
        self.tls
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.url)
    }
}

pub fn parse(url: &str) -> Result<Endpoint, &'static str> {
    let uri: Uri = url.parse().map_err(|_| "not a valid URL")?;
    let host = uri.host().ok_or("missing host")?;
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("credentials in the URL are not allowed");
    }
    let tls = match uri.scheme_str() {
        Some("wss") => true,
        Some("ws") if is_loopback(host) => false,
        Some("ws") => return Err("plain ws:// is only allowed to this computer; use wss://"),
        _ => return Err("scheme must be wss://"),
    };
    Ok(Endpoint {
        url: url.to_owned(),
        host: bare(host).to_owned(),
        port: uri.port_u16().unwrap_or(if tls { 443 } else { 80 }),
        tls,
    })
}

fn bare(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

fn is_loopback(host: &str) -> bool {
    let bare = bare(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_wss_and_loopback_ws() {
        assert!(parse("wss://signal.example.com/v1/ws").unwrap().is_tls());
        assert!(parse("wss://203.0.113.7:443/v1/ws").is_ok());
        for ok in [
            "ws://127.0.0.1:8080/v1/ws",
            "ws://127.9.9.9/v1/ws",
            "ws://[::1]:8080/v1/ws",
            "ws://localhost:8080/v1/ws",
            "ws://LOCALHOST/v1/ws",
        ] {
            assert!(!parse(ok).unwrap().is_tls(), "{ok}");
        }
    }

    #[test]
    fn host_and_port_are_split_off() {
        for (url, host, port) in [
            ("wss://signal.example.com/v1/ws", "signal.example.com", 443),
            ("wss://203.0.113.7:8443/v1/ws", "203.0.113.7", 8443),
            ("ws://[::1]:8080/v1/ws", "::1", 8080),
            ("ws://localhost/v1/ws", "localhost", 80),
        ] {
            let e = parse(url).unwrap();
            assert_eq!((e.host(), e.port()), (host, port), "{url}");
        }
    }

    #[test]
    fn rejects_everything_else() {
        for bad in [
            "ws://signal.example.com/v1/ws",
            "ws://192.168.1.2/v1/ws",
            "ws://localhost.example.com/v1/ws",
            "ws://127.0.0.1.example.com/v1/ws",
            "https://signal.example.com/v1/ws",
            "wss:///v1/ws",
            "wss://user:pw@signal.example.com/v1/ws",
            "signal.example.com",
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
