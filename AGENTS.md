# AGENTS.md — Engineering Operating Manual for `pqtrace`

This repository implements **`pqtrace`**, an open-core **Runtime Cryptographic Observability & Silent-Downgrade Engine** (Rust + Aya eBPF + Drop-in TypeScript/Python RFC 9964 JWT Migration SDKs + Control Plane Ingestion Server).

Every AI coding agent and human contributor working in this repository **MUST** uphold the architecture, security invariants, and verification gates documented below.

---

## 1. Repository Layout

```text
.
├── Cargo.toml                     # Workspace root v0.2.0 (Apache-2.0 OR MIT)
├── Dockerfile.agent               # Multi-arch (amd64/arm64) eBPF agent image (`embed-ebpf`)
├── Dockerfile.server              # Multi-arch (amd64/arm64) Control Plane server image
├── AGENTS.md                      # This file (future-agent operating rules)
├── ARCHITECTURE.md                # End-to-end 5-layer architecture & Control Plane schema
├── README.md                      # User quickstart, CLI reference, benchmarks
├── .github/workflows/
│   ├── ci.yml                     # Rust, TS SDK, Python SDK CI
│   ├── containers.yml             # Multi-arch Buildx + QEMU GHCR container builds
│   └── release.yml                # Cross-platform binary releases
├── docs/
│   ├── PROTOCOL_SPEC.md           # TLS 1.2/1.3, ECH, TCP reassembly, HTTP/1.1 & h2, RFC 9964
│   ├── CBOM_SPEC.md               # CycloneDX 1.6 cryptoProperties, signed CBOMs, SARIF v2.1.0, Prometheus
│   ├── SECURITY_MODEL.md          # Zero-PII guarantees, probe SSRF guardrails, CBOM signing, API auth, JWT shield
│   ├── AUDIT_NOTES.md             # Engineering audit findings & mitigations
│   └── ROADMAP.md                 # OSS + Enterprise execution plan
├── crates/
│   ├── pqtrace-core/              # Pure-Rust wire parser, TCP reassembler, HTTP/h2 auth, PCAP, remediation
│   ├── pqtrace-probe/             # Zero-C-dep RFC 10024 wire prober (+ optional `full-tls` rustls-aws-lc-rs)
│   ├── pqtrace-cbom/              # CycloneDX 1.6 CBOM (with ML-DSA-65 / ES384 signing & verification), SARIF v2.1.0, Prometheus
│   ├── pqtrace-ebpf-common/       # #![no_std] #[repr(C)] ABI structs shared with Linux Aya eBPF
│   ├── pqtrace-ebpf/              # Linux Aya eBPF TC/socket + SSL_write uprobe (uses ctx.load_bytes)
│   ├── pqtrace-server/            # Axum + SQLite/PostgreSQL Control Plane collector, Bearer auth, webhooks & dashboard
│   └── pqtrace-cli/               # `pqtrace` binary (`demo`, `probe`, `scan-pcap`, `docker-audit`, `fix-repo`, `server`, `scan`, `verify-cbom`)
├── charts/
│   └── pqtrace-agent/             # Production Kubernetes Helm chart (self-contained Aya eBPF DaemonSet + pqtrace-server)
├── sdks/
│   ├── ts-jwt-bridge/             # @pqtrace/jwt-bridge (TypeScript, @noble/post-quantum, RFC 9964 AKP)
│   └── py-pqtrace-jwt/            # pqtrace-jwt (Python, cryptography.mldsa, RFC 9964 AKP)
├── site/                          # Zero-CDN public PQC downgrade leaderboard microsite (`index.html`, `data.js`)
├── action/                        # pqtrace-action GitHub Action
├── bench/                         # Docker base-image PQC downgrade matrix config & empirical results
└── RELEASE_CHECKLIST.md           # Launch & publishing runbook (GitHub, crates.io, npm, PyPI, Pages)
```

---

## 2. Eight Non-Negotiable Engineering Rules

Future agents modifying or extending code **MUST NOT** regress any of the following 8 invariants:

1. **Sequence-Aware TCP Reassembly (`pqtrace-core::reassembly`)**
   - PQC `ClientHello` messages (`X25519MLKEM768` adds ~1,176B) routinely exceed a 1,460B TCP MSS and span 2+ TCP segments.
   - `TcpHandshakeReassembler` **MUST** anchor flows using `base_seq = syn_seq.wrapping_add(1)` (correctly handling TCP Fast Open payloads on `SYN` where payload starts at `ISN + 1`), track chunks by relative byte offset `seq.wrapping_sub(base_seq)`, ignore duplicate retransmissions, handle out-of-order segments, and enforce `MAX_FLOW_BYTES = 16_384` and bounded flow eviction.
   - Never revert to single-packet payload slicing.

2. **Asymmetric `key_share` + ECH Detection (`pqtrace-core::tls`)**
   - `KeyShareClientHello` (`ClientHello` extension `0x0033`) starts with a **2-byte `client_shares` vector length prefix** followed by N `(group: u16, len: u16, key_exchange: [u8; len])` entries.
   - `KeyShareServerHello` (`ServerHello` extension `0x0033`) is a **single `KeyShareEntry` with NO outer 2-byte vector length prefix**.
   - `KeyShareHelloRetryRequest` (when `ServerHello.random == HRR_MAGIC`) is a **bare 2-byte `NamedGroup`** with no length prefix or opaque bytes.
   - Extension `0xfe0d` (`encrypted_client_hello`) **MUST** set `ech_detected = true` and flag the `ClientHello` SNI as `outer_sni_only` so public ECH outer SNIs (e.g., `cloudflare-ech.com`) are never misattributed as the real inner destination.

3. **Aya eBPF Nonlinear `sk_buff` Safety (`pqtrace-ebpf`)**
   - Linux GRO/TSO `sk_buff` packets are frequently nonlinear (paged/fragmented). Direct `ctx.data()` / `ctx.data_end()` pointer arithmetic truncates or drops multi-segment PQC `ClientHello` records.
   - Always read packet bytes via `ctx.load_bytes(offset, &mut scratch_buf[..len])` (`bpf_skb_load_bytes`) backed by a `PerCpuArray<[u8; 2048]>` map to stay well under the 512-byte eBPF stack limit.

4. **Zero-C-Dependency Default Wire Prober (`pqtrace-probe`)**
   - Default `pqtrace probe` builds a raw RFC 10024 TLS 1.3 `ClientHello` over `tokio::net::TcpStream` and parses the server's `ServerHello` / `HelloRetryRequest` using `pqtrace-core::tls`.
   - This keeps `cargo build --workspace` and `cargo test --workspace` 100% free of CMake/NASM (`aws-lc-sys`) on Windows, macOS, and minimal Linux runners.
   - `rustls` + `rustls-aws-lc-rs` belongs strictly behind the opt-in Cargo feature `full-tls`.

5. **HTTP/2 (`h2`) + HTTP/1.1 Auth Header Inspection (`pqtrace-core::http_auth`)**
   - Inspect both plaintext/uprobe HTTP/1.1 headers and HTTP/2 `HEADERS` frames (`frame_type = 0x01`, supporting static/dynamic HPACK index + literal + Huffman string decoding).
   - For `Authorization: Bearer <hdr>.<payload>.<sig>`, base64url-decode **ONLY segment 0 (`hdr`)**. **Immediately discard** payload, signature, cookies, and body bytes—zero PII or bearer secrets may ever be stored, logged, or sent over telemetry.
   - Automatically classify `X-Hub-Signature-256`, `Stripe-Signature`, and `X-Slack-Signature` as `SafeSymmetric` (`HMAC-SHA256`) to eliminate false positives.

6. **Cross-Platform `docker-audit` & `--matrix` (`pqtrace-cli`)**
   - `pqtrace docker-audit` spawns a target container + a `--network container:<id>` capture sidecar writing `.pcap` to a shared host temp volume and reads it through `pqtrace-core::pcap` so it runs on Windows Docker Desktop, macOS, and Linux without host eBPF.
   - `pqtrace docker-audit --matrix <toml> --report-md <path> --report-json <path>` executes matrix benchmarks and emits reproducible JSON + Markdown leaderboard artifacts.

7. **Zero-Setup `pqtrace demo` (`pqtrace-cli`)**
   - Synthetic `.pcap` fixtures are embedded via `include_bytes!` so `pqtrace demo` runs 100% offline with zero privileges or external dependencies.

8. **Control Plane Collector, Web Dashboard & CLI Telemetry (`crates/pqtrace-server`, `pqtrace-cli`)**
   - Axum collector supporting both SQLite (`sqlite://...` / `pqtrace.db` via `rusqlite` bundled) and PostgreSQL (`postgres://...` via `sqlx` `TelemetryStore` trait) exposing `GET /` (zero-CDN single-page HTML/JS dashboard with Cluster/Namespace/Verdict filters and API-key login), `POST /v1/telemetry`, `GET /v1/cbom`, `GET /v1/findings`, and `GET /healthz`.
   - Supports optional Bearer API-key authentication (`--api-key` / `PQTRACE_API_KEY`) protecting `/v1/*` routes while keeping `/healthz` public, and Slack/JSON webhook alerting (`--webhook-url` / `PQTRACE_WEBHOOK_URL`) deduplicated per `(cluster, container_image, sni)` `SilentClientDowngrade` tuple.
   - Startable directly via `pqtrace server --port 8080`. All CLI scan commands (`demo`, `probe`, `scan-pcap`, `docker-audit`, `scan`) accept `--endpoint <url>` / `PQTRACE_ENDPOINT`, `--api-key` / `PQTRACE_API_KEY`, `--cluster` / `PQTRACE_CLUSTER`, and `--namespace` / `PQTRACE_NAMESPACE`.
   - `pqtrace-cli` supports `--features embed-ebpf` to embed the compiled `pqtrace-ebpf` ELF via `include_bytes!` for zero-flag container deployments while keeping Windows/macOS builds zero-dependency.

---

## 3. Platform & Build Commands

### Windows / macOS / Linux (Host Workspace)
```bash
cargo test --workspace
cargo run -p pqtrace-cli -- demo
cargo run -p pqtrace-cli -- probe api.openai.com:443
```

### TypeScript SDK (`@pqtrace/jwt-bridge`)
```bash
cd sdks/ts-jwt-bridge
npm install
npm test
npm run build
```

### Python SDK (`pqtrace-jwt`)
```bash
cd sdks/py-pqtrace-jwt
pytest
```

### Linux Aya eBPF Kernel Crate (`pqtrace-ebpf`)
`pqtrace-ebpf` is excluded from default workspace members because it targets `bpfel-unknown-none` on Linux. Build it inside Linux / WSL2 / Docker (`Dockerfile.ebpf` or nightly + `bpf-linker`):
```bash
cargo +nightly build --manifest-path crates/pqtrace-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core
```

---

## 4. Extending `pqtrace` Safely

- **Adding an IANA `NamedGroup`**: Update `crates/pqtrace-core/src/pqc.rs` (`classify_named_group`, `named_group_name`, `nist_quantum_security_level`) and `docs/PROTOCOL_SPEC.md`, then add a unit test in `pqtrace-core/src/tls.rs`.
- **Adding a Base-Image Remediation Rule**: Update `crates/pqtrace-core/src/remediation.rs` with exact version bounds and verified upgrade target, plus unit tests.
- **Modifying Telemetry / CBOM Schemas**: Update `crates/pqtrace-ebpf-common/src/lib.rs`, `crates/pqtrace-cbom`, `crates/pqtrace-server`, and `docs/CBOM_SPEC.md` together, keeping `SpecVersion = "1.6"` valid against `bom-1.6.schema.json`.
- **SDK Changes**: Both `@pqtrace/jwt-bridge` and `pqtrace-jwt` MUST keep symmetric RFC 9964 (`kty: "AKP"`, 32-byte seed-only `"priv"`, RFC 7638 thumbprint) and strict `kid`-to-`kty`/`alg` confusion shields. Never expose `"priv"`, `"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`, or `"oth"` from public JWKS serializers.
