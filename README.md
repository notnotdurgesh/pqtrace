# `pqtrace` — Runtime Cryptographic Observability & Silent-Downgrade Engine

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**`pqtrace`** captures what running containers and applications *actually* negotiate on the wire, detects **silent post-quantum TLS downgrades** (`X25519` / `P-256` negotiated against endpoints that already support `X25519MLKEM768`), inspects HTTP/1.1 & HTTP/2 JWT auth headers without persisting PII, and generates a verified **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** and **GitHub SARIF v2.1.0** report.

> Built for the post-**NSA PP-26-4956** (Dec 2, 2026) and **RFC 10024** / **RFC 9964** migration wave.

---

## Why Existing Scanners Miss Silent Downgrades

| Tool Category | What It Checks | Blind Spot |
|---|---|---|
| **Static AST / Regex Scanners** | Application source files (`.ts`, `.py`, `.go`, `.rs`) | Misses inherited runtime `libssl.so` / Node / Go TLS behavior; wastes sprints flagging safe `HMAC-SHA256` webhooks. |
| **External Port Probers** | Public ingress (`api.yourapp.com:443`) | Misses outbound container egress (`api.openai.com`, Stripe, Postgres, internal east-west traffic) silently downgrading to `X25519`. |
| **`pqtrace` (Wire + Active Probe + eBPF)** | **Actual wire `ClientHello`/`ServerHello` + container image + JWT headers** | Detects silent client downgrades, ECH outer SNI masking, multi-segment PQC handshakes, and outputs exact base-image upgrades. |

---

## Quickstart

### 0. Install Prebuilt Binaries (Linux / macOS / Windows)
```bash
# Linux / macOS
curl -LsSf https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.sh | sh
```
```powershell
# Windows PowerShell
irm https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.ps1 | iex
```

### 1. Run the Zero-Setup Offline Demo (Any OS)
```bash
cargo run -p pqtrace-cli -- demo
```
Showcases embedded multi-segment `X25519MLKEM768` reassembly, `SILENT_CLIENT_DOWNGRADE` detection (`node:20-slim` -> `api.openai.com`), HTTP/2 `ES256` JWT flagging, webhook `HMAC-SHA256` suppression, remediation hints, and CycloneDX 1.6 CBOM export.

### 2. Probe Live Endpoints for RFC 10024 PQC Support
```bash
cargo run -p pqtrace-cli -- probe api.openai.com:443 api.anthropic.com:443 generativelanguage.googleapis.com:443
```
Uses a zero-C-dependency pure-Rust RFC 10024 wire prober to verify `X25519MLKEM768` (`0x11EC`) support and measure handshake bloat vs. 1,460-byte TCP MSS.

### 3. Scan a Packet Capture & Emit CycloneDX 1.6 CBOM / SARIF
```bash
cargo run -p pqtrace-cli -- scan-pcap capture.pcapng --format cyclonedx --out cbom.json
cargo run -p pqtrace-cli -- scan-pcap capture.pcapng --format sarif --out pqtrace.sarif --fail-on-downgrade
```

### 4. Audit Docker Base Images (Works on Windows Docker Desktop, macOS, Linux)
```bash
cargo run -p pqtrace-cli -- docker-audit node:20-slim node:22-slim --target api.openai.com:443
cargo run -p pqtrace-cli -- docker-audit --matrix bench/matrix.toml --report-md bench/results/leaderboard.md --report-json bench/results/leaderboard.json
```

### 5. Run the Control Plane Dashboard & Ship CLI Telemetry
```bash
cargo run -p pqtrace-cli -- server --port 8080 --db pqtrace.db
# Open http://127.0.0.1:8080/ in your browser, then ship findings from any command:
cargo run -p pqtrace-cli -- demo --endpoint http://127.0.0.1:8080
cargo run -p pqtrace-cli -- probe api.openai.com:443 --endpoint http://127.0.0.1:8080
```

### 6. Auto-Fix Dockerfiles & Terraform TLS Policies (`fix-repo`)
```bash
cargo run -p pqtrace-cli -- fix-repo . --diff --pr-body pr-summary.md
cargo run -p pqtrace-cli -- fix-repo . --apply
```

### 7. Deploy to Kubernetes (`charts/pqtrace-agent`) & Explore Leaderboard (`site/`)
```bash
helm install pqtrace ./charts/pqtrace-agent --namespace pqtrace-system --create-namespace
```
Open [`site/index.html`](file:///c:/Users/durge/Downloads/pytrace/site/index.html) directly in any browser (works offline via `file://` or over HTTP) to explore the full `33 × 21` container PQC downgrade leaderboard.

- **Repository**: https://github.com/notnotdurgesh/pqtrace
- **Enterprise Pilot Contact**: [durgesh.coco@gmail.com](mailto:durgesh.coco@gmail.com?subject=pqtrace%20Enterprise%20Pilot)

---

## Drop-In Dual-Signing JWT Migration SDKs (RFC 9964)

Migrate from `ES256`/`EdDSA` to `ML-DSA-65` (`kty: "AKP"`) without breaking legacy third-party OIDC verifiers:

- **TypeScript**: [`sdks/ts-jwt-bridge`](file:///c:/Users/durge/Downloads/pytrace/sdks/ts-jwt-bridge) (`@pqtrace/jwt-bridge`)
- **Python**: [`sdks/py-pqtrace-jwt`](file:///c:/Users/durge/Downloads/pytrace/sdks/py-pqtrace-jwt) (`pqtrace-jwt`)

Both provide:
- Overlapping dual-`kid` JWKS rotation (`ML-DSA-65` + `ES384`)
- Strict `alg` confusion shield (`kid` -> `kty` <-> `alg` enforcement; blocks `alg: none` & `HS256` substitution)
- Private-key export sanitizer (strips `priv`, `d`, `p`, `q`, etc. from public JWKS)

---

## Documentation & Specifications

- [AGENTS.md](file:///c:/Users/durge/Downloads/pytrace/AGENTS.md) — Future-agent operating manual & invariants
- [ARCHITECTURE.md](file:///c:/Users/durge/Downloads/pytrace/ARCHITECTURE.md) — 5-layer architecture, eBPF pipeline & Control Plane schema
- [docs/PROTOCOL_SPEC.md](file:///c:/Users/durge/Downloads/pytrace/docs/PROTOCOL_SPEC.md) — Wire-level TLS, ECH, TCP reassembly, HTTP/2 HPACK & RFC 9964 specs
- [docs/CBOM_SPEC.md](file:///c:/Users/durge/Downloads/pytrace/docs/CBOM_SPEC.md) — CycloneDX 1.6, SARIF v2.1.0 & Prometheus schemas
- [docs/SECURITY_MODEL.md](file:///c:/Users/durge/Downloads/pytrace/docs/SECURITY_MODEL.md) — Zero-PII guarantees & threat model
- [docs/AUDIT_NOTES.md](file:///c:/Users/durge/Downloads/pytrace/docs/AUDIT_NOTES.md) — Engineering audit & architectural fixes
- [docs/ROADMAP.md](file:///c:/Users/durge/Downloads/pytrace/docs/ROADMAP.md) — 4-week execution & enterprise roadmap

---

## License

Dual-licensed under **Apache-2.0 OR MIT**.
