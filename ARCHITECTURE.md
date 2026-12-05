# `pqtrace` System Architecture

## 1. End-to-End 5-Layer Pipeline

`pqtrace` separates **platform-specific capture** from **pure-Rust wire analysis**, **active probing**, **policy scoring**, and **compliance/control-plane export**.

```mermaid
flowchart TB
    subgraph L1["Layer 1: Capture & Ingestion"]
        EBPF["pqtrace-ebpf (Linux Aya TC + SSL_write uprobe)"]
        PCAP["pqtrace-core::pcap (.pcap / .pcapng reader)"]
        DOCKER["pqtrace-cli docker-audit (Sidecar tcpdump -> .pcap)"]
        DEMO["pqtrace-cli demo (Embedded include_bytes! fixtures)"]
    end

    subgraph L2["Layer 2: Reassembly & Protocol Parsing (pqtrace-core)"]
        REASM["Sequence-Aware TCP Flow Reassembler (ISN+1 / TFO / 16 KiB)"]
        TLS["Asymmetric TLS 1.2/1.3 + HRR + ECH (0xfe0d) Parser"]
        HTTP["HTTP/1.1 & HTTP/2 (h2) HPACK Auth / Webhook Classifier"]
    end

    subgraph L3["Layer 3: Attribution & Active Probe"]
        PROBE["pqtrace-probe (Pure-Rust RFC 10024 Prober + 24h Cache)"]
        ATTR["PID / cgroup_id / /proc/&lt;pid&gt;/maps / ELF &amp; Container Resolver (linux_attr)"]
        REM["Base-Image & Runtime Remediation Engine"]
    end

    subgraph L4["Layer 4: Policy & Compliance Engine"]
        SCORE["NSA PP-26-4956 Risk Scorer & Downgrade Verdict"]
    end

    subgraph L5["Layer 5: Outputs & Enterprise Control Plane"]
        CLI["Terminal Table / JSON / CI Exit Gate / verify-cbom"]
        CBOM["Signed CycloneDX 1.6 CBOM (ML-DSA-65 / ES384) + SARIF v2.1.0 + Prometheus"]
        SRV["pqtrace-server (Axum + SQLite/PostgreSQL + Bearer Auth + Webhooks)"]
    end

    L1 --> REASM --> TLS --> SCORE
    L1 --> HTTP --> SCORE
    SCORE --> PROBE --> REM --> L5
    EBPF --> ATTR --> REM
    SCORE --> L5
```

---

## 2. Component Responsibilities

### `crates/pqtrace-core` (Zero-OS-Dependency Core)
- **`reassembly.rs`**: Sequence-aware TCP handshake reassembler tracking `base_seq = isn.wrapping_add(1)` (supporting TFO payloads on `SYN`, out-of-order segments, duplicate retransmissions, and bounded 16 KiB per-flow buffering).
- **`tls.rs`**: Parses TLS record headers and handshake messages (`ClientHello`, `ServerHello`, `HelloRetryRequest`, `ServerKeyExchange`). Uses separate parsers for `KeyShareClientHello` (2-byte outer vector length) vs `KeyShareServerHello` (single `KeyShareEntry`) vs `KeyShareHelloRetryRequest` (2-byte group), and detects ECH (`0xfe0d`) to mark outer SNIs as `outer_sni_only`.
- **`pqc.rs`**: Classifies IANA `NamedGroup` values into `PqcPosture` (`HybridPostQuantum`, `PurePostQuantum`, `Priority1EccExit`, `LegacyClassical`), computes NSA `PP-26-4956` priority and handshake MTU bloat (`exceeds_single_mss` above 1,460 bytes).
- **`http_auth.rs`**: Inspects HTTP/1.1 header blocks and HTTP/2 `HEADERS` (`0x01`) frames (static/literal/Huffman HPACK decoder). Extracts **only** JOSE header segment 0 of `Authorization: Bearer` tokens and drops payload/signature/body bytes immediately. Suppresses `X-Hub-Signature-256`, `Stripe-Signature`, and `X-Slack-Signature` as `SafeSymmetric`.
- **`pcap.rs`**: Pure-Rust `.pcap` and `.pcapng` parser decoding Ethernet / Linux SLL / Raw IP -> IPv4/IPv6 -> TCP into `TcpHandshakeReassembler`.
- **`remediation.rs`**: Maps runtime fingerprints (`OpenSSL 3.0.x`, `node:20-slim`, `python:3.12-slim`, `golang:1.23`) to concrete upgrade guidance.

### `crates/pqtrace-probe`
- Pure-Rust RFC 10024 wire prober over `tokio::net::TcpStream` (`No CMake / NASM` required on Windows or minimal Linux).
- Sends a minimal TLS 1.3 `ClientHello` offering `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`), `X25519` (`0x001D`), `secp256r1` (`0x0017`) and parses the server's `ServerHello` / `HelloRetryRequest`.
- Optional `full-tls` Cargo feature integrates `rustls` + `rustls-aws-lc-rs`.
- Enforces 24h TTL SNI cache, token-bucket rate limit, and private/RFC-1918 IP guard (`--probe-private`).

### `crates/pqtrace-ebpf-common` & `crates/pqtrace-ebpf`
- `pqtrace-ebpf-common` (`#![no_std]`): Shared `#[repr(C)]` event structs (`WireTlsChunkEvent`, `SslHeaderChunkEvent`, `FlowTuple`).
- `pqtrace-ebpf` (Linux `bpfel-unknown-none`):
  - `tc` classifier using `ctx.load_bytes()` (`bpf_skb_load_bytes`) into a `PerCpuArray<[u8; 2048]>` map to capture nonlinear GRO/TSO `sk_buff` TLS handshake segments safely.
  - `uprobe` on `SSL_write` / `SSL_read` capturing only the first 512 bytes of HTTP headers alongside `bpf_get_current_cgroup_id()` and `bpf_get_current_pid_tgid()`.

### `crates/pqtrace-cbom`
- **CycloneDX 1.6 CBOM** (`bom-1.6.schema.json`) emitting `cryptographic-asset` components (`algorithm`, `protocol`, `related-crypto-material`) and dependency graphs, including `pqtrace:cluster`, `pqtrace:namespace`, `pqtrace:pod_name`, `pqtrace:container_id`, and `pqtrace:runtime_lib` properties.
- **Cryptographic CBOM Attestation (`signing.rs`)**: `--sign-cbom` (plus optional `--sign-key <pem_or_jwk_path>`, defaulting to `ML-DSA-65` FIPS 204 AKP or `ES384` P-384 ECDSA JWK + RFC 8785 canonical SHA-256 BOM digest) verifiable offline via `pqtrace verify-cbom <cbom.json>` (exits `0` on valid, `1` on tampered/unsigned).
- **SARIF v2.1.0** rule mapper (`PQTRACE-001`..`PQTRACE-006`).
- **Prometheus** text exporter.

### `crates/pqtrace-server` (Enterprise Control Plane Collector)
Axum collector implementing fleet aggregation over a dual `TelemetryStore` trait supporting **SQLite** (`sqlite://...` / `pqtrace.db` via `rusqlite` bundled) and **PostgreSQL** (`postgres://...` via `sqlx`) for multi-replica deployments:

#### HTTP Endpoints
| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/` | Public | Zero-CDN embedded single-page Control Plane Dashboard (Bearer token login, Cluster/Namespace/Verdict filters, NSA PP-26-4956 breakdown, silent downgrades by image, 1-click CBOM download) |
| `GET` | `/healthz` | Public | Liveness, storage backend, and auth readiness probe |
| `POST` | `/v1/telemetry` | Bearer (`--api-key`) | Ingest `TelemetryBatch` (`cluster`, `namespace`, node ID, container metadata, TLS findings, auth header classifications; zero PII) and dispatch deduplicated Slack/JSON webhooks (`--webhook-url`) on new `(cluster, container_image, sni)` `SilentClientDowngrade` tuples |
| `GET` | `/v1/findings` | Bearer (`--api-key`) | Query aggregated silent downgrades & NSA Priority #1 exposures (filterable by `cluster`, `namespace`, `verdict`) |
| `GET` | `/v1/cbom` | Bearer (`--api-key`) | Aggregate all stored fleet findings into a unified CycloneDX 1.6 CBOM JSON document |

#### Relational Schema (SQLite & PostgreSQL)
```sql
CREATE TABLE IF NOT EXISTS telemetry_batches (
    id TEXT PRIMARY KEY,
    cluster TEXT NOT NULL,
    namespace TEXT,
    node_name TEXT NOT NULL,
    received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tls_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, -- BIGSERIAL in PostgreSQL
    batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
    cluster TEXT NOT NULL,
    namespace TEXT,
    pod_name TEXT,
    container_id TEXT,
    container_image TEXT,
    runtime_lib TEXT,
    sni TEXT NOT NULL,
    ech_detected INTEGER NOT NULL DEFAULT 0, -- BOOLEAN in PostgreSQL
    negotiated_group_id INTEGER NOT NULL,
    negotiated_group_name TEXT NOT NULL,
    posture TEXT NOT NULL,
    remote_supports_pqc INTEGER,
    verdict TEXT NOT NULL,
    remediation TEXT,
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, -- BIGSERIAL in PostgreSQL
    batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
    cluster TEXT NOT NULL,
    namespace TEXT,
    protocol TEXT NOT NULL,
    host TEXT,
    kind TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    posture TEXT NOT NULL,
    suppressed_safe INTEGER NOT NULL DEFAULT 0,
    observed_at TEXT NOT NULL
);
```

### `crates/pqtrace-cli` (CLI, Linux Runtime Attribution & Automated Remediation)
- `demo`, `probe`, `scan-pcap`, `docker-audit` (`--matrix`, `--report-md`, `--report-json`), `server`, `scan` (Linux Aya eBPF with optional `embed-ebpf` feature), and `verify-cbom`.
- **`linux_attr.rs`**: Resolves live `(pid, cgroup_id)` events on Linux via `/proc/<pid>/cgroup` (cgroup v1/v2 `docker-`, `cri-containerd-`, `kubepods`), Docker/containerd runtime metadata, `/proc/<pid>/maps`, and ELF strings/buildinfo (`libssl.so*`, statically linked `node`, Python `_ssl`, Go `runtime.buildVersion` `go1.23` vs `go1.24+`), feeding directly into `remediation` and `pqtrace-cbom`.
- **`fix-repo`** (`src/fix_repo.rs`): Scans repositories for quantum-downgrading `Dockerfile*` base images (preserving `--platform=...` and multi-stage `AS <alias>`) and legacy Terraform (`aws_lb_listener` / `aws_cloudfront_distribution`) TLS policies, supporting `--diff`, `--apply`, `--pr-body <path>`, `--create-pr` (creates branch `pqtrace/pqc-remediation-<ts>`, commits, pushes, and opens a GitHub PR with Before/After CycloneDX 1.6 risk reduction), and `--format table|json`.

### `charts/pqtrace-agent` & Multi-Arch Containers (`Dockerfile.agent`, `Dockerfile.server`)
- Multi-arch (`linux/amd64`, `linux/arm64`) images published to `ghcr.io/notnotdurgesh/pqtrace-agent` (self-contained `embed-ebpf` binary, zero `--ebpf-obj` flags needed) and `ghcr.io/notnotdurgesh/pqtrace-server`.
- Helm chart deploying `pqtrace-agent` as a Linux `DaemonSet` with minimal capabilities (`BPF`, `NET_ADMIN`, `PERFMON`, read-only `/sys/fs/bpf` & `/sys/kernel/debug`) streaming telemetry to `pqtrace-server`.

### `site/` (Public PQC Leaderboard Microsite)
- Zero-dependency static site (`site/index.html`, `site/data.js`, `site/leaderboard.json`) generated directly from `bench/results/full_leaderboard.json`, compatible with both HTTP hosting and direct `file://` inspection.

### `sdks/ts-jwt-bridge` & `sdks/py-pqtrace-jwt`
Drop-in dual-signing JWT migration SDKs implementing **RFC 9964** (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` with `kty: "AKP"`, 32-byte seed `"priv"`, RFC 7638 thumbprints) alongside classical `ES384` keys, strict `kid`-bound algorithm-confusion protection, and private-key export sanitization.
