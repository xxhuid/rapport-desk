//! Rapport signaling server. Stage 0: starts and exits.
#![forbid(unsafe_code)]

fn version_line() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

fn main() {
    tracing_subscriber::fmt().with_target(false).init();
    tracing::info!("{}", version_line());
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_line_names_the_package() {
        assert!(super::version_line().starts_with("rapport-"));
    }
}
