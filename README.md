# `pqtrace`

**Runtime Post-Quantum Cryptographic Observability, Silent-Downgrade Remediation & RFC 9964 JWT Migration Engine.**

[![CI](https://github.com/notnotdurgesh/pqtrace/actions/workflows/ci.yml/badge.svg)](https://github.com/notnotdurgesh/pqtrace/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)
[![crates.io](https://img.shields.io/crates/v/pqtrace-cli.svg)](https://crates.io/crates/pqtrace-cli)
[![npm](https://img.shields.io/npm/v/@pqtrace/jwt-bridge.svg)](https://www.npmjs.com/package/@pqtrace/jwt-bridge)
[![PyPI](https://img.shields.io/pypi/v/pqtrace-jwt.svg)](https://pypi.org/project/pqtrace-jwt/)
[![CycloneDX 1.6](https://img.shields.io/badge/CBOM-CycloneDX%201.6-0f766e.svg)](docs/CBOM_SPEC.md)
[![NSA PP-26-4956](https://img.shields.io/badge/Compliance-NSA%20PP--26--4956-1d4ed8.svg)](docs/PROTOCOL_SPEC.md)

`pqtrace` captures what running containers and services actually negotiate on the wire—detecting **silent post-quantum TLS downgrades** (`X25519` / `P-256` against `X25519MLKEM768`-capable endpoints) and emitting verified **CycloneDX 1.6 CBOMs** and **SARIF v2.1.0** reports with zero PII persisted. It pairs passive wire/eBPF observability and pure-Rust RFC 10024 probing with automated `Dockerfile`/Terraform remediation (`pqtrace fix-repo`) and drop-in **RFC 9964 (`ML-DSA-65` + `ES384`)** JWT bridge SDKs for TypeScript and Python.

---

## Why Existing Scanners Miss Silent Downgrades

| Tool Category | What It Checks | Blind Spot |
|---|---|---|
| **Static AST / Regex Scanners** | Application source files (`.ts`, `.py`, `.go`, `.rs`) | Misses inherited runtime `libssl.so` / Node / Go TLS behavior; wastes sprints flagging safe `HMAC-SHA256` webhooks. |
| **External Port Probers** | Public ingress (`api.yourapp.com:443`) | Misses outbound container egress (`api.openai.com`, Stripe, Postgres, internal east-west traffic) silently downgrading to `X25519`. |
| **`pqtrace` (Wire + Active Probe + eBPF)** | **Actual wire `ClientHello`/`ServerHello` + container image + JWT headers** | Detects silent client downgrades, ECH outer SNI masking (`0xfe0d`), multi-segment >1,460B PQC handshakes, and outputs exact base-image fixes. |

---

## 30-Second Quickstart

### Install Prebuilt Binaries (Linux / macOS / Windows)

```bash
# Linux / macOS
curl -LsSf https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.sh | sh
```

```powershell
# Windows PowerShell
irm https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.ps1 | iex
```

Or build/run directly from source with Cargo (zero CMake/NASM dependencies required):

### 1. Zero-Setup Offline Demo (Any OS)

```bash
cargo run -p pqtrace-cli -- demo
```

Parses an embedded synthetic `.pcap` fixture showcasing multi-segment `X25519MLKEM768` TCP reassembly, `SILENT_CLIENT_DOWNGRADE` (`node:20-slim` -> `api.openai.com`), ECH outer SNI flagging (`cloudflare-ech.com`), HTTP/2 `ML-DSA-65` & HTTP/1.1 `ES256` JWT classification, webhook `HMAC-SHA256` suppression, and exact remediation hints.

### 2. Probe Live Endpoints for RFC 10024 PQC Support

```bash
cargo run -p pqtrace-cli -- probe api.openai.com:443 api.anthropic.com:443 generativelanguage.googleapis.com:443
```

Uses a zero-C-dependency pure-Rust RFC 10024 wire prober to verify `X25519MLKEM768` (`0x11EC`) / `SecP256r1MLKEM768` (`0x11EB`) support, handle `HelloRetryRequest`, and measure `ClientHello` bloat against the 1,460-byte TCP MSS.

### 3. Audit Docker Base Images (`docker-audit`)

```bash
# Audit specific images against live endpoints (works on Windows Docker Desktop, macOS, Linux)
cargo run -p pqtrace-cli -- docker-audit node:20-slim node:22.20-slim --target api.openai.com:443

# Run a reproducible benchmark matrix
cargo run -p pqtrace-cli -- docker-audit --matrix bench/matrix.toml --report-md bench/results/leaderboard.md --report-json bench/results/leaderboard.json
```

### 4. Auto-Fix Dockerfiles, Terraform & Open Remediation PRs (`fix-repo`)

```bash
# Preview unified diff and generate a PR summary without modifying files
cargo run -p pqtrace-cli -- fix-repo . --diff --pr-body pr-summary.md

# Apply base-image and Terraform TLS policy upgrades in-place
cargo run -p pqtrace-cli -- fix-repo . --apply

# Apply fixes on branch pqtrace/pqc-remediation-<ts>, commit, push, and open a GitHub PR
cargo run -p pqtrace-cli -- fix-repo . --create-pr
```

### 5. Launch the Enterprise Control Plane Dashboard & Ship CLI Telemetry (`server`)

```bash
# SQLite (default) with optional Bearer API key and Slack/JSON downgrade webhook:
cargo run -p pqtrace-cli -- server --port 8080 --db pqtrace.db --api-key my-secret --webhook-url https://hooks.slack.com/services/...

# Or PostgreSQL for multi-replica deployments:
cargo run -p pqtrace-cli -- server --port 8080 --db postgres://pqtrace:pass@db.internal:5432/pqtrace

# Open http://127.0.0.1:8080/ in your browser, then ship findings from any command:
cargo run -p pqtrace-cli -- demo --endpoint http://127.0.0.1:8080 --api-key my-secret --cluster prod --namespace payments
cargo run -p pqtrace-cli -- probe api.openai.com:443 --endpoint http://127.0.0.1:8080 --api-key my-secret
```

### 6. Scan Packet Captures & Emit Signed CycloneDX 1.6 CBOMs / SARIF

```bash
cargo run -p pqtrace-cli -- scan-pcap capture.pcapng --format cyclonedx --sign-cbom --out cbom.json
# Or sign with an existing P-384 PEM or RFC 9964 AKP JWK key:
cargo run -p pqtrace-cli -- scan-pcap capture.pcapng --format cyclonedx --sign-cbom --sign-key signing.jwk.json --out cbom.json
cargo run -p pqtrace-cli -- verify-cbom cbom.json
cargo run -p pqtrace-cli -- scan-pcap capture.pcapng --format sarif --out pqtrace.sarif --fail-on-downgrade
```

---

## Empirical Benchmark: `33` Docker Images × `21` Live APIs (`693` Pairs)

We audited **693 container × API pairs** (`33` official Docker Hub base images × `21` live AI/cloud APIs, **`0` `PULL_FAILED` errors**) using `pqtrace docker-audit --matrix bench/matrix.toml`:

- **`262`** `QuantumSafe` (`X25519MLKEM768` / `0x11EC`)
- **`235`** `SilentClientDowngrade` (client silently fell back to `X25519` against a `X25519MLKEM768`-capable endpoint)
- **`118`** `Priority1EccExit` (both sides classical `X25519`; `4 / 21` target APIs: `api.github.com`, `api.sendgrid.com`, `api.stripe.com`, `slack.com`)
- **`78`** `NO_TLS_CAPTURED` (minimal base images lacking a default TLS client CLI)
- **`17 / 21`** live APIs already support `X25519MLKEM768` (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `cloudflare.com`, `aws.amazon.com`, `cloud.google.com`, `azure.microsoft.com`, `vercel.com`, `supabase.com`, `huggingface.co`, `api.cohere.com`, `api.groq.com`, `api.mistral.ai`, `api.twilio.com`, `discord.com`, `linear.app`, `sentry.io`)

### Selected Runtime Cliffs from `bench/results/full_leaderboard.json`

| Base Image | Negotiated Group(s) | `QuantumSafe` | `SilentClientDowngrade` | `Priority1EccExit` | `NO_TLS_CAPTURED` |
|---|---|---:|---:|---:|---:|
| `node:18-slim` / `node:20-slim` / `node:20-alpine` | `X25519` | `0` | **`17`** | `4` | `0` |
| `node:22-slim` / `node:22.20-slim` / `node:24-slim` | `X25519MLKEM768`, `X25519` | **`17`** | `0` | `4` | `0` |
| `golang:1.22-alpine` | `X25519` | `0` | **`17`** | `4` | `0` |
| `golang:1.23-alpine` | `X25519Kyber768Draft00`, `X25519` | `0` | **`17`** | `4` | `0` |
| `golang:1.24-alpine` / `golang:1.25-alpine` | `X25519MLKEM768`, `X25519` | **`17`** | `0` | `4` | `0` |
| `debian:bookworm-slim` | `X25519` | `0` | **`15`** | `3` | `3` |
| `debian:trixie-slim` | `X25519MLKEM768`, `X25519` | **`15`** | `0` | `3` | `3` |
| `alpine:3.20` | `X25519` | `0` | **`16`** | `4` | `1` |
| `alpine:3.22` / `alpine:3.24` | `X25519MLKEM768`, `X25519` | **`13`** | `0` | `3` / `4` | `5` / `4` |
| `ubuntu:22.04` / `ubuntu:24.04` / `ubuntu:25.04` | `X25519` | `0` | **`14`** / **`16`** / **`14`** | `4` / `4` / `3` | `3` / `1` / `4` |
| `eclipse-temurin:21-jre-jammy` / `noble` | `X25519` | `0` | **`17`** | `4` | `0` |
| `rust:1.85-slim` | `X25519` | `0` | **`17`** | `4` | `0` |
| `python:3.10-slim` .. `3.13-alpine`, `ruby:3.3-slim`, `php:8.3-cli` | `X25519MLKEM768`, `X25519` | **`17`** | `0` | `4` | `0` |

> Explore all 693 rows live on the **[Interactive Leaderboard](https://notnotdurgesh.github.io/pqtrace/site/)**, in [`bench/results/FULL_LEADERBOARD.md`](bench/results/FULL_LEADERBOARD.md), [`bench/results/full_leaderboard.json`](bench/results/full_leaderboard.json), or open [`site/index.html`](site/index.html) offline in any browser.

---

## Architecture

```mermaid
flowchart TB
    subgraph Capture["Layer 1: Capture & Ingestion"]
        EBPF["pqtrace-ebpf (Linux Aya TC + SSL_write uprobe)"]
        PCAP["pqtrace-core::pcap (.pcap / .pcapng)"]
        DOCKER["pqtrace docker-audit (Sidecar tcpdump -> .pcap)"]
        DEMO["pqtrace demo (Embedded include_bytes! fixture)"]
    end

    subgraph Core["Layer 2: Reassembly & Protocol Parsing (pqtrace-core)"]
        REASM["Sequence-Aware TCP Reassembler (ISN+1 / TFO / 16 KiB)"]
        TLS["Asymmetric TLS 1.2/1.3 + HRR + ECH (0xfe0d) Parser"]
        HTTP["HTTP/1.1 & HTTP/2 HPACK Auth / Webhook Classifier"]
    end

    subgraph ProbeRem["Layer 3: Active Probe & Remediation"]
        PROBE["pqtrace-probe (Pure-Rust RFC 10024 Prober + 24h Cache)"]
        REM["Remediation Engine & fix-repo (Dockerfile + Terraform)"]
    end

    subgraph Policy["Layer 4: Compliance & Control Plane"]
        VERDICT["NSA PP-26-4956 Verdict Scorer"]
        CBOM["CycloneDX 1.6 CBOM + SARIF v2.1.0 + Prometheus"]
        SRV["pqtrace-server (Axum + SQLite Collector & Dashboard)"]
    end

    Capture --> REASM --> TLS --> VERDICT
    Capture --> HTTP --> VERDICT
    VERDICT --> PROBE --> REM
    VERDICT --> CBOM
    VERDICT --> SRV
```

---

## Sample CycloneDX 1.6 CBOM Output

Generated via `pqtrace demo --format cyclonedx`:

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:ade993cd-dba2-4150-aaed-618fcd66fda1",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-04T20:58:06.996932600+00:00",
    "tools": [
      { "vendor": "pqtrace", "name": "pqtrace", "version": "0.1.0" }
    ]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto-kex-0x11ec",
      "name": "X25519MLKEM768",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "kem",
          "parameterSet": "X25519MLKEM768",
          "cryptoFunctions": ["keygen", "encapsulate"],
          "classicalSecurityLevel": 128,
          "nistQuantumSecurityLevel": 3
        }
      }
    }
  ]
}
```

---

## Drop-In Dual-Signing JWT Migration SDKs (RFC 9964)

Migrate from `ES256`/`ES384` to **`ML-DSA-65`** (`kty: "AKP"`, 32-byte seed-only `"priv"`, RFC 7638 thumbprint) without breaking legacy OIDC verifiers. Both SDKs include overlapping dual-`kid` rotation, strict `alg=none` / `HS*` / `kid->kty<->alg` confusion shields, and public JWKS private-field sanitization.

<table>
<tr>
<th>TypeScript (<code>@pqtrace/jwt-bridge</code>)</th>
<th>Python (<code>pqtrace-jwt</code>)</th>
</tr>
<tr>
<td>

```ts
import { DualKeyManager, verifyJwtStrict } from "@pqtrace/jwt-bridge";

const mgr = new DualKeyManager({
  pqAlg: "ML-DSA-65",
  classicalAlg: "ES384",
});
const jwks = mgr.exportPublicJwks(); // zero private fields

const { pqToken, classicalToken } = mgr.issueDualTokens({
  sub: "user_123",
  scope: "read:cbom",
});

const verified = verifyJwtStrict(pqToken, jwks);
mgr.rotateKeys(); // retiring keys stay in JWKS for overlap
```

</td>
<td>

```python
from pqtrace_jwt import DualKeyManager, verify_jwt_strict

mgr = DualKeyManager(pq_alg="ML-DSA-65", classical_alg="ES384")
jwks = mgr.export_public_jwks()  # zero private fields

pq_token, classical_token = mgr.issue_dual_tokens({
    "sub": "user_42",
    "scope": "read:cbom",
})

header, payload = verify_jwt_strict(pq_token, jwks)
mgr.rotate_keys()  # retiring keys stay in JWKS for overlap
```

</td>
</tr>
</table>

- TypeScript package guide: [`sdks/ts-jwt-bridge/README.md`](sdks/ts-jwt-bridge/README.md)
- Python package guide: [`sdks/py-pqtrace-jwt/README.md`](sdks/py-pqtrace-jwt/README.md)

---

## Kubernetes & GitHub Actions

### Helm Chart (`charts/pqtrace-agent`)

Deploy the Linux Aya eBPF `DaemonSet` (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`) and `pqtrace-server` Control Plane:

```bash
helm install pqtrace ./charts/pqtrace-agent --namespace pqtrace-system --create-namespace
```

### GitHub Action (`action/action.yml`)

```yaml
- uses: notnotdurgesh/pqtrace/action@v0.2.0
  with:
    pcap: demo
    format: sarif
    out: pqtrace-report.sarif
    fail-on-downgrade: "true"
```

---

## Zero-PII & SSRF Safety Guarantees

- **Zero-PII Auth Inspection**: `pqtrace` decodes **only segment 0 (JOSE header)** of `Authorization: Bearer <hdr>.<payload>.<sig>` tokens to read `alg`/`kid`/`typ` and immediately discards claims, signatures, cookies, and HTTP bodies. eBPF `SSL_write` uprobes cap reads at 512 bytes.
- **Webhook False-Positive Suppression**: `X-Hub-Signature-256`, `Stripe-Signature`, and `X-Slack-Signature` are classified as `SafeSymmetric` (`HMAC-SHA256`).
- **SSRF / RFC-1918 Active-Probe Guardrails**: `pqtrace probe` and `scan-pcap` refuse loopback, RFC 1918 private, link-local, multicast, and IPv6 unique-local addresses by default unless `--probe-private` is explicitly passed (or disable active probing entirely via `scan-pcap --no-active-probe`).

See [SECURITY.md](SECURITY.md) and [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for the full threat model and vulnerability disclosure policy.

---

## CLI Reference

| Command | Key Options & Defaults |
|---|---|
| `pqtrace demo` | `--format <table\|json\|cyclonedx\|sarif\|prom>` (`table`), `--out <PATH>`, `--sign-cbom`, `--sign-alg <ml-dsa-65\|es384>`, `--sign-key <PATH>` (`PQTRACE_SIGN_KEY`), `--endpoint <URL>` (`PQTRACE_ENDPOINT`), `--api-key <KEY>` (`PQTRACE_API_KEY`), `--cluster` (`demo-cluster`, `PQTRACE_CLUSTER`), `--namespace` (`PQTRACE_NAMESPACE`), `--node-name` (`pqtrace-demo`, `PQTRACE_NODE_NAME`) |
| `pqtrace probe <TARGETS>...` | `--timeout-ms` (`5000`), `--probe-private`, `--format <table\|json\|cyclonedx\|sarif\|prom>` (`table`), `--endpoint <URL>` (`PQTRACE_ENDPOINT`), `--api-key <KEY>` (`PQTRACE_API_KEY`), `--cluster` (`local`, `PQTRACE_CLUSTER`), `--namespace` (`PQTRACE_NAMESPACE`), `--node-name` (`pqtrace-probe`, `PQTRACE_NODE_NAME`) |
| `pqtrace scan-pcap <FILE>` | `--format` (`table`), `--out <PATH>`, `--sign-cbom`, `--sign-alg <ml-dsa-65\|es384>`, `--sign-key <PATH>` (`PQTRACE_SIGN_KEY`), `--no-active-probe`, `--probe-private`, `--fail-on-downgrade`, `--endpoint <URL>` (`PQTRACE_ENDPOINT`), `--api-key <KEY>` (`PQTRACE_API_KEY`), `--cluster` (`local`, `PQTRACE_CLUSTER`), `--namespace` (`PQTRACE_NAMESPACE`), `--node-name` (`pqtrace-pcap`, `PQTRACE_NODE_NAME`) |
| `pqtrace docker-audit [IMAGES]...` | `--target` (`api.openai.com:443`), `--capture-image` (`alpine:3.20`), `--matrix <TOML>`, `--report-md <PATH>`, `--report-json <PATH>`, `--format` (`table`), `--out <PATH>`, `--sign-cbom`, `--sign-alg <ml-dsa-65\|es384>`, `--sign-key <PATH>` (`PQTRACE_SIGN_KEY`), `--fail-on-downgrade`, `--endpoint <URL>` (`PQTRACE_ENDPOINT`), `--api-key <KEY>` (`PQTRACE_API_KEY`), `--cluster` (`docker-audit`, `PQTRACE_CLUSTER`), `--namespace` (`PQTRACE_NAMESPACE`), `--node-name` (`docker-desktop`, `PQTRACE_NODE_NAME`) |
| `pqtrace fix-repo [PATH]` | `[PATH]` (`.`), `--apply`, `--diff`, `--pr-body <PATH>`, `--create-pr`, `--repo <OWNER/REPO>`, `--base-branch <BRANCH>`, `--github-token <TOKEN>` (`GITHUB_TOKEN`), `--format` (`table`) |
| `pqtrace server` | `--host` (`127.0.0.1`), `--port` (`8080`), `--db` (`pqtrace.db` / `sqlite://...` / `postgres://...`, `PQTRACE_DB`), `--api-key` (`PQTRACE_API_KEY`), `--webhook-url` (`PQTRACE_WEBHOOK_URL`) |
| `pqtrace scan` | `--ebpf-obj <PATH>` (`PQTRACE_EBPF_OBJ`; optional with `embed-ebpf`), `--iface` (`eth0`), `--endpoint`, `--api-key`, `--cluster`, `--namespace`, `--node-name`, `--format` (`cyclonedx`), `--out`, `--sign-cbom`, `--sign-alg`, `--sign-key`, `--duration-secs` — Linux host kernel Aya eBPF + live `/proc` attribution |
| `pqtrace verify-cbom <FILE>` | `--json` — offline cryptographic verification (`ML-DSA-65` / `ES384` + SHA-256 canonical digest; exits `0` on valid, `1` on tampered/unsigned) |

---

## Documentation & Specifications

- [ARCHITECTURE.md](ARCHITECTURE.md) — 5-layer architecture, Aya eBPF pipeline & Control Plane SQLite schema
- [AGENTS.md](AGENTS.md) — Engineering operating manual & 8 non-negotiable invariants
- [CONTRIBUTING.md](CONTRIBUTING.md) — Workspace setup, Linux eBPF builds & test commands
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure & privacy/SSRF guarantees
- [docs/PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md) — TLS 1.2/1.3, ECH, TCP reassembly, HTTP/2 HPACK & RFC 9964 specs
- [docs/CBOM_SPEC.md](docs/CBOM_SPEC.md) — CycloneDX 1.6, SARIF v2.1.0 & Prometheus schemas
- [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) — Zero-PII guarantees & threat model
- [docs/AUDIT_NOTES.md](docs/AUDIT_NOTES.md) — Engineering audit findings & architectural mitigations
- [docs/ROADMAP.md](docs/ROADMAP.md) — Execution & launch roadmap

---

## Enterprise Pilot

Deploying `pqtrace` across multi-cluster Kubernetes (`charts/pqtrace-agent`) or custom CI/CD pipelines?

- **Repository**: https://github.com/notnotdurgesh/pqtrace
- **Live Leaderboard**: https://notnotdurgesh.github.io/pqtrace/site/
- **Packages**: [crates.io (`pqtrace-cli`)](https://crates.io/crates/pqtrace-cli) · [npm (`@pqtrace/jwt-bridge`)](https://www.npmjs.com/package/@pqtrace/jwt-bridge) · [PyPI (`pqtrace-jwt`)](https://pypi.org/project/pqtrace-jwt/)
- **Enterprise Pilot Contact**: [durgesh.coco@gmail.com](mailto:durgesh.coco@gmail.com?subject=pqtrace%20Enterprise%20Pilot)

---

## License

Dual-licensed under **[Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT)**.
