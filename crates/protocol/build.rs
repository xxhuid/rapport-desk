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
    prost_build::Config::new().compile_fds(fds)?;
    Ok(())
}
