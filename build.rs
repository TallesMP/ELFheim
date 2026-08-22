//! Builds the freestanding loader stub (`stub/`) and exposes its ELF via
//! `STUB_ELF_PATH` for `src/loader.rs` to `include_bytes!`.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let stub_dir = manifest.join("stub");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let stub_target = out_dir.join("stub-target");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());

    println!("cargo:rerun-if-changed=stub/src");
    println!("cargo:rerun-if-changed=stub/Cargo.toml");
    println!("cargo:rerun-if-changed=stub/.cargo/config.toml");

    // `cargo rustc` so the freestanding link flags apply only to the final stub
    // crate; dependencies and their build scripts link normally (with libc).
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(&stub_dir)
        .arg("rustc")
        .arg("--release")
        .arg("--target-dir")
        .arg(&stub_target)
        .arg("--")
        .args(["-C", "link-arg=-nostartfiles"])
        .args(["-C", "link-arg=-nostdlib"])
        .args(["-C", "link-arg=-static-pie"]);
    // Don't leak this crate's compile env into the stub build.
    for key in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_MANIFEST_DIR",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
    ] {
        cmd.env_remove(key);
    }

    let status = cmd.status().expect("failed to spawn cargo for the stub");
    assert!(status.success(), "stub build failed");

    let built = stub_target.join("release").join("elfheim-stub");
    let dest = out_dir.join("stub.elf");
    std::fs::copy(&built, &dest).expect("failed to copy stub ELF into OUT_DIR");
    println!("cargo:rustc-env=STUB_ELF_PATH={}", dest.display());
}
