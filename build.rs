use std::path::PathBuf;
use std::process::Command;

fn run(command: &mut Command) {
    let status = command
        .status()
        .expect("failed to start assembly toolchain");
    assert!(status.success(), "stub assembly failed");
}

fn main() {
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=stub/asm");
    println!("cargo:rerun-if-changed=stub/link.ld");
    let object = out.join("stub.o");
    let binary = out.join("stub.bin");
    run(Command::new("as")
        .current_dir(&root)
        .args(["--64", "-I", "stub/asm", "stub/asm/entry.S", "-o"])
        .arg(&object));
    run(Command::new("ld")
        .current_dir(&root)
        .args([
            "-m",
            "elf_x86_64",
            "-T",
            "stub/link.ld",
            "--oformat=binary",
            "-o",
        ])
        .arg(&binary)
        .arg(&object));
    println!("cargo:rustc-env=STUB_BIN_PATH={}", binary.display());
}
