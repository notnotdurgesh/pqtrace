# `pqtrace` Execution & Launch Roadmap

## Milestone 1: Core Wire Engine, Prober, CBOM & Demo (Complete in Initial Build)
- Pure-Rust sequence-aware TCP reassembler (`ISN + 1`, TFO, out-of-order, 16 KiB/flow)
- TLS 1.2/1.3 wire parser with asymmetric `key_share`, HRR, and ECH (`0xfe0d`) detection
- HTTP/1.1 + HTTP/2 `h2` HPACK JWT header classifier & webhook HMAC-SHA256 suppressor
- Zero-C-dependency RFC 10024 wire prober (`pqtrace-probe`) + optional `full-tls` feature
- CycloneDX 1.6 CBOM, GitHub SARIF v2.1.0, and Prometheus exporters (`pqtrace-cbom`)
- Offline `pqtrace demo`, `pqtrace probe`, `pqtrace scan-pcap`

## Milestone 2: Container Attribution, eBPF & Cross-Platform Docker Audit
- Linux Aya eBPF crate (`pqtrace-ebpf` using `ctx.load_bytes` + `PerCpuArray<[u8; 2048]>`) + shared ABI (`pqtrace-ebpf-common`)
- `pqtrace docker-audit` sidecar `.pcap` capture + `--matrix <toml>` reproducible leaderboard generator
- `pqtrace-server` Axum + SQLite collector (`POST /v1/telemetry`, `GET /v1/cbom`, `GET /v1/findings`)

## Milestone 3: RFC 9964 Dual-Signing JWT Bridge SDKs & CI Action
- `@pqtrace/jwt-bridge` (TypeScript, `@noble/post-quantum`)
- `pqtrace-jwt` (Python, `cryptography.mldsa`)
- `pqtrace-action` GitHub Action + CI workflow

## Milestone 4: Runtime Verification, Control Plane Dashboard, Matrix & Release Packaging (Complete)
- Verified Linux `bpfel-unknown-none` Aya eBPF build via `Dockerfile.ebpf`
- Single-page zero-CDN web dashboard at `GET /` (`pqtrace server --port 8080`) + CLI `--endpoint` / `PQTRACE_ENDPOINT` telemetry shipping
- Expanded `bench/matrix.toml` (30+ Docker images x 20+ developer APIs) with `--report-md` & `--report-json` leaderboard outputs
- Cross-platform `cargo-dist` release automation (`.github/workflows/release.yml`, `dist-workspace.toml`) & prebuilt binary caching in `action/action.yml`
## Milestone 5: Launch Readiness, 33×21 Leaderboard, Repo Auto-Fixer & Helm Chart (Complete)
- Hardened `docker-audit --matrix` (single pull per unique image, graceful timeouts, incremental JSON/MD flush) and executed the 33×21 empirical leaderboard (`bench/results/FULL_LEADERBOARD.md`, `bench/results/full_leaderboard.json`)
- Zero-dependency public leaderboard microsite (`site/index.html`, `site/data.js`, `site/leaderboard.json`) working over both HTTP and `file://`
- `pqtrace fix-repo` automated remediation for multi-stage `Dockerfile*` base images and AWS ALB/CloudFront Terraform TLS policies (`--diff`, `--apply`, `--pr-body`)
- Production Kubernetes Helm chart (`charts/pqtrace-agent`) with least-privilege eBPF `DaemonSet` (`BPF`, `NET_ADMIN`, `PERFMON`)
- Verified `cargo package`, `npm pack --dry-run`, `python -m build`, and documented launch runbook (`RELEASE_CHECKLIST.md`)
