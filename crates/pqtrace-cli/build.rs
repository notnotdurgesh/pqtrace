use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=PQTRACE_EBPF_OBJ");

    if env::var_os("CARGO_FEATURE_EMBED_EBPF").is_none() {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let dest = out_dir.join("pqtrace-ebpf.elf");

    let candidate = env::var_os("PQTRACE_EBPF_OBJ")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let ws_path = manifest_dir.join("../../target/bpfel-unknown-none/release/pqtrace-ebpf");
            if ws_path.exists() {
                ws_path
            } else {
                manifest_dir.join("../pqtrace-ebpf/target/bpfel-unknown-none/release/pqtrace-ebpf")
            }
        });

    println!("cargo:rerun-if-changed={}", candidate.display());

    if !candidate.exists() {
        panic!(
            "embed-ebpf feature enabled, but compiled eBPF ELF was not found at '{}'. \
             Build it first with: cargo +nightly build --release --manifest-path crates/pqtrace-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core",
            candidate.display()
        );
    }

    fs::copy(&candidate, &dest).unwrap_or_else(|e| {
        panic!(
            "failed to copy compiled eBPF ELF from '{}' to '{}': {e}",
            candidate.display(),
            dest.display()
        )
    });
}
