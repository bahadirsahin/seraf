//! Generates the gRPC code from `proto/seraf/v1` with `protox`, a pure Rust
//! protobuf compiler, so the build needs no `protoc` binary and no network.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?).join("../../proto");
    let files = ["seraf/v1/variables.proto", "seraf/v1/identity.proto"];

    println!("cargo:rerun-if-changed={}", proto_root.display());
    let descriptors = protox::compile(files, [&proto_root])?;

    let mut config = prost_build::Config::new();
    // These two messages carry a value or a token. They get a hand-written
    // redacted `Debug` and a zeroizing `Drop` in `lib.rs`.
    config.skip_debug(["seraf.v1.Variable", "seraf.v1.EnrollRequest"]);

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .build_transport(false)
        .compile_fds_with_config(descriptors, config)?;
    Ok(())
}
