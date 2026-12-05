# Contributing to `pqtrace`

Thank you for contributing to `pqtrace`! Before opening a pull request, please review the architectural invariants in [AGENTS.md](AGENTS.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Workspace Layout

- `crates/pqtrace-core` — Pure-Rust TLS 1.2/1.3 wire parser, sequence-aware TCP reassembler, HTTP/1.1 & HTTP/2 HPACK auth classifier, `.pcap`/`.pcapng` reader, and remediation engine
- `crates/pqtrace-probe` — Zero-C-dependency RFC 10024 wire prober (`full-tls` optional feature for `rustls-aws-lc-rs`)
- `crates/pqtrace-cbom` — CycloneDX 1.6 CBOM, GitHub SARIF v2.1.0, and Prometheus exporters
- `crates/pqtrace-ebpf-common` — `#![no_std]` `#[repr(C)]` ABI shared with Linux Aya eBPF
- `crates/pqtrace-ebpf` — Linux Aya eBPF TC classifier and `SSL_write` uprobe (`bpfel-unknown-none`)
- `crates/pqtrace-server` — Axum + SQLite/PostgreSQL Control Plane collector, Bearer auth, webhooks, and embedded dashboard
- `crates/pqtrace-cli` — `pqtrace` CLI binary (`demo`, `probe`, `scan-pcap`, `docker-audit`, `fix-repo`, `server`, `scan`, `verify-cbom`)
- `sdks/ts-jwt-bridge` — `@pqtrace/jwt-bridge` TypeScript RFC 9964 dual-signing SDK
- `sdks/py-pqtrace-jwt` — `pqtrace-jwt` Python RFC 9964 dual-signing SDK
- `charts/pqtrace-agent` — Kubernetes Helm chart (Aya eBPF DaemonSet + Control Plane)

---

## Development & Verification Commands

### 1. Rust Host Workspace (Windows, macOS, Linux)

No CMake or NASM installation is required for default builds:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
cargo run -p pqtrace-cli -- demo
```

### 2. Linux Aya eBPF Kernel Crate (`pqtrace-ebpf`)

`pqtrace-ebpf` targets `bpfel-unknown-none` and is excluded from default host workspace builds. Build it on Linux, WSL2, or via Docker:

```bash
# Option A: Docker builder
docker build -f Dockerfile.ebpf -t pqtrace-ebpf-builder .
docker run --rm pqtrace-ebpf-builder

# Option B: Local Linux nightly toolchain + bpf-linker
cargo +nightly build --release --manifest-path crates/pqtrace-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core
```

### 3. TypeScript SDK (`@pqtrace/jwt-bridge`)

```bash
cd sdks/ts-jwt-bridge
npm install
npm run build
npm test
```

### 4. Python SDK (`pqtrace-jwt`)

```bash
cd sdks/py-pqtrace-jwt
pip install -e ".[dev]"
pytest
```

---

## Engineering Guidelines

1. **Maintain Zero-PII Guarantees**: Never store, log, or transmit JWT payload claims, signatures, cookies, or HTTP bodies.
2. **Preserve TCP Reassembly & Asymmetric TLS Parsing**: PQC `ClientHello` payloads exceed the 1,460B TCP MSS; keep sequence-aware `ISN + 1` reassembly and separate `KeyShareClientHello` / `KeyShareServerHello` / `KeyShareHelloRetryRequest` parsers intact.
3. **Keep Default Builds Pure-Rust**: Keep `rustls-aws-lc-rs` strictly behind `pqtrace-probe`'s opt-in `full-tls` feature.
4. **Update Specs & Tests Together**: Changes to `NamedGroup` tables, CBOM/SARIF schemas, or CLI flags should update `docs/` and include unit tests.

---

## Licensing

By contributing to `pqtrace`, you agree that your contributions will be dual-licensed under **Apache-2.0 OR MIT** (see [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT)).
