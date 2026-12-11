//! Compiles `proto/` with protox (pure Rust, no system `protoc`) and
//! generates Rust types with prost.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../proto");
    let files = ["common", "signal", "peer", "session", "ipc"]
        .map(|f| proto_root.join(format!("rapport/v1/{f}.proto")));

    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
    }

    let fds = protox::compile(&files, [&proto_root])?;
    // Messages that carry passwords, the TOTP secret, recovery codes or an
    // invite code get a hand-written, redacted `Debug` (src/redacted.rs).
    let secret_messages = [
        ".rapport.v1.SetPassword",
        ".rapport.v1.TotpBegin",
        ".rapport.v1.TotpPending",
        ".rapport.v1.TotpConfirm",
        ".rapport.v1.RecoveryCodes",
        ".rapport.v1.TotpDisable",
        ".rapport.v1.RegenerateRecoveryCodes",
        ".rapport.v1.SetInviteCode",
    ];
    prost_build::Config::new()
        .skip_debug(secret_messages)
        .compile_fds(fds)?;
    Ok(())
}
