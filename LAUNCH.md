# `pqtrace` Launch Copy Kit

All empirical figures below come directly from [`bench/results/full_leaderboard.json`](bench/results/full_leaderboard.json) (`33` official Docker Hub base images × `21` live AI/cloud APIs = **`693` audited pairs**, **`0` `PULL_FAILED` rows**):

- **Total container × API pairs audited**: `693` (`33` base images × `21` targets)
- **Target APIs already supporting `X25519MLKEM768` (`0x11EC`)**: `17 / 21` (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `cloudflare.com`, `vercel.com`, `supabase.com`, `api.twilio.com`, `huggingface.co`, `api.cohere.com`, `api.groq.com`, `api.mistral.ai`, `aws.amazon.com`, `cloud.google.com`, `azure.microsoft.com`, `discord.com`, `linear.app`, `sentry.io`)
- **Target APIs still negotiating classical ECC (`X25519`)**: `4 / 21` (`api.github.com`, `api.sendgrid.com`, `api.stripe.com`, `slack.com`)
- **Quantum-safe (`QuantumSafe` — `X25519MLKEM768`)**: `262` pairs
- **Silent client downgrades (`SilentClientDowngrade`)**: `235` pairs (container offered classical `X25519` to a `X25519MLKEM768`-capable server without logging any warning)
- **Classical ECC on both sides (`Priority1EccExit`)**: `118` pairs
- **Uncaptured (`NO_TLS_CAPTURED`)**: `78` pairs (minimal images lacking a default TLS client binary)

---

## 1. Hacker News (`Show HN`)

**Title:**
> Show HN: pqtrace – Catch containers silently downgrading post-quantum TLS (693 container×API benchmarks)

**Body:**
```text
Hey HN,

I built pqtrace, an open-source (Apache-2.0 / MIT) runtime cryptographic observability engine in Rust + Linux Aya eBPF that captures what containers actually negotiate on the wire—and flags silent post-quantum TLS downgrades.

Why we built it:
Even though 17 of 21 major AI and cloud APIs we tested (OpenAI, Anthropic, Gemini, Cloudflare, AWS, GCP, Azure, Vercel, Hugging Face, Groq, etc.) already support RFC 10024 hybrid ML-KEM (X25519MLKEM768 / 0x11EC), older container base images silently fall back to classical X25519 with zero errors or warnings in application logs.

We audited 693 container × API pairs (33 official Docker Hub base images × 21 APIs) using `pqtrace docker-audit`:
- 262 pairs negotiated QuantumSafe X25519MLKEM768
- 235 pairs were SilentClientDowngrade (container dropped to X25519 against a PQC-capable API)
- 118 pairs were Priority1EccExit (classical X25519 on both sides, e.g., Stripe, GitHub, Slack, SendGrid)
- Sharp runtime cliffs:
  - node:18-slim / node:20-slim / node:20-alpine silently downgrade 17/17 PQC APIs; node:22-slim / node:22.20-slim / node:24-slim negotiate X25519MLKEM768 on 17/17
  - golang:1.22-alpine / golang:1.23-alpine silently downgrade 17/17; golang:1.24-alpine / 1.25-alpine negotiate X25519MLKEM768 on 17/17
  - debian:bookworm-slim silently downgrades 15/15 captured PQC APIs; debian:trixie-slim negotiates X25519MLKEM768 on 15/15
  - eclipse-temurin:21-jre-jammy, eclipse-temurin:21-jre-noble, rust:1.85-slim, and ubuntu:22.04/24.04/25.04 all silently downgrade outbound TLS to X25519

What's in the repo:
1. Pure-Rust wire parser + sequence-aware TCP reassembler (X25519MLKEM768 ClientHello bloat spans >1,460B MSS across 2+ TCP segments) + ECH outer SNI detection + HTTP/1.1 & HTTP/2 HPACK JWT alg inspection (decodes only header segment 0, zero PII).
2. Zero-C-dep RFC 10024 wire prober (`pqtrace probe`) + cross-platform `pqtrace docker-audit` (works on Windows/macOS/Linux via capture sidecar).
3. `pqtrace fix-repo` to rewrite downgrading Dockerfiles & legacy AWS ALB/CloudFront Terraform policies (plus `--create-pr`), plus signed CycloneDX 1.6 CBOM (`--sign-cbom` / `pqtrace verify-cbom`) & SARIF v2.1.0 output.
4. Multi-arch Linux Aya eBPF DaemonSet (`charts/pqtrace-agent`, `ghcr.io/notnotdurgesh/pqtrace-agent`) + Axum/SQLite/PostgreSQL Control Plane (`pqtrace server`, `ghcr.io/notnotdurgesh/pqtrace-server`) + drop-in TypeScript & Python RFC 9964 (`kty: "AKP"`, ML-DSA-65 + ES384) JWT bridge SDKs.

Try the zero-setup offline demo in 5 seconds:
  cargo run -p pqtrace-cli -- demo

Repo: https://github.com/notnotdurgesh/pqtrace
Live Leaderboard: https://notnotdurgesh.github.io/pqtrace/site/
Crates / npm / PyPI: pqtrace-cli | @pqtrace/jwt-bridge | pqtrace-jwt
Enterprise pilots: durgesh.coco@gmail.com
```

---

## 2. X (Twitter) & LinkedIn

### X Post / Thread Starter
```text
Your containers are probably silently downgrading post-quantum TLS right now—with zero errors in your logs.

We audited 693 container × API pairs (33 Docker Hub images × 21 AI/cloud APIs) with `pqtrace`:
• 17/21 APIs already support X25519MLKEM768 (OpenAI, Anthropic, Gemini, AWS, GCP, Azure, Cloudflare)
• 262 handshakes were QuantumSafe
• 235 handshakes were SilentClientDowngrade (client dropped to X25519)
• 118 were Priority1EccExit (Stripe, GitHub, Slack, SendGrid still on X25519)

The cliff is sharp:
- node:20-slim -> 17/17 silent downgrades | node:22.20-slim -> 17/17 ML-KEM
- golang:1.23-alpine -> 17/17 silent downgrades | golang:1.24-alpine -> 17/17 ML-KEM
- debian:bookworm-slim -> X25519 | debian:trixie-slim -> X25519MLKEM768

Open-source Rust + eBPF + CycloneDX 1.6 CBOM + 1-command Dockerfile auto-fix:
https://github.com/notnotdurgesh/pqtrace
```

### LinkedIn Post
```text
Most teams assume upgrading their ingress load balancer makes them ready for NSA PP-26-4956 / post-quantum TLS. Outbound container egress tells a very different story.

We built `pqtrace` (open-source, Rust + Linux Aya eBPF) and empirically audited 693 container × API pairs across 33 official Docker Hub base images and 21 production AI/cloud APIs:

• 17 of 21 APIs (OpenAI, Anthropic, Google Gemini, AWS, GCP, Azure, Cloudflare, Vercel, Supabase, Hugging Face) already negotiate RFC 10024 hybrid ML-KEM (`X25519MLKEM768`).
• Yet 235 of the 693 audited pairs resulted in a `SilentClientDowngrade`: the container silently negotiated classical `X25519` without raising a single warning.
• 262 pairs were `QuantumSafe` (`X25519MLKEM768`), and 118 pairs hit `Priority1EccExit` (classical ECC on both sides).

`pqtrace` detects these silent downgrades on the wire (reassembling multi-segment >1,460B PQC ClientHellos), inspects HTTP/1.1 & HTTP/2 JWT headers with zero PII, generates CycloneDX 1.6 CBOMs and SARIF reports, and includes `pqtrace fix-repo` to automatically patch Dockerfiles and AWS ALB/CloudFront Terraform TLS policies.

Try it locally in one command (`cargo run -p pqtrace-cli -- demo`) or explore the full interactive benchmark leaderboard:
Repo: https://github.com/notnotdurgesh/pqtrace
Leaderboard: https://notnotdurgesh.github.io/pqtrace/site/
Enterprise Kubernetes eBPF pilot inquiries: durgesh.coco@gmail.com
```

---

## 3. Reddit (`r/rust`, `r/netsec`, `r/devops`)

### `r/rust`
**Title:** `pqtrace: Runtime post-quantum TLS (X25519MLKEM768) observability & silent-downgrade engine in Rust + Aya eBPF`
```text
I built `pqtrace` in Rust (Apache-2.0 / MIT) to detect containers and services silently downgrading RFC 10024 hybrid post-quantum TLS (`X25519MLKEM768` / `0x11EC`) back to classical `X25519`.

Interesting Rust engineering pieces in the workspace:
- **Sequence-aware TCP handshake reassembler (`pqtrace-core`)**: `X25519MLKEM768` adds ~1,176 bytes to `ClientHello`, pushing it past a 1,460B TCP MSS so it spans 2+ TCP segments. Reassembly anchors at `base_seq = syn_seq.wrapping_add(1)` (supporting TFO) and handles out-of-order/duplicate segments cleanly.
- **Zero-C-dep RFC 10024 wire prober (`pqtrace-probe`)**: Builds raw `ClientHello` frames over `tokio::net::TcpStream` with zero CMake/NASM (`aws-lc-sys`) required on default builds (full `rustls-aws-lc-rs` is behind `--features full-tls`).
- **Aya eBPF kernel crate (`pqtrace-ebpf`)**: Uses `ctx.load_bytes` (`bpf_skb_load_bytes`) backed by a `PerCpuArray<[u8; 2048]>` map to safely inspect nonlinear `sk_buff` packets under the 512B stack limit.
- **HTTP/2 HPACK + HTTP/1.1 zero-PII JWT header inspection**: Decodes only JWT segment 0 (`alg`/`kid`) and immediately drops payload/signature bytes.

We also ran `pqtrace docker-audit` across 693 image × API pairs (33 base images × 21 APIs): 262 QuantumSafe, 235 SilentClientDowngrade, 118 Priority1EccExit.

Repo: https://github.com/notnotdurgesh/pqtrace
```

### `r/netsec`
**Title:** `Empirical audit of 693 Docker base image × AI/cloud API TLS handshakes: 235 silent post-quantum (X25519MLKEM768) downgrades`
```text
While 17 of 21 major AI & cloud endpoints we probed (OpenAI, Anthropic, Google Gemini, Cloudflare, AWS, GCP, Azure, Vercel, Supabase, Hugging Face, etc.) already negotiate RFC 10024 `X25519MLKEM768`, older container base images silently downgrade outbound TLS to classical `X25519` without logging anything.

Empirical results from `pqtrace docker-audit` across 693 container × API pairs (33 Docker Hub images × 21 targets, 0 pull failures):
- **262** `QuantumSafe` (`X25519MLKEM768`)
- **235** `SilentClientDowngrade` (client offered classical `X25519` to a PQC-capable server)
- **118** `Priority1EccExit` (classical `X25519` on both ends — Stripe, GitHub, Slack, SendGrid)
- **78** `NO_TLS_CAPTURED` (minimal images without a default TLS client CLI)

`pqtrace` handles multi-segment >1,460B PQC `ClientHello` TCP reassembly, flags ECH outer SNIs (`0xfe0d`) so outer SNIs like `cloudflare-ech.com` aren't misattributed, suppresses webhook `HMAC-SHA256` false positives (`X-Hub-Signature-256`, `Stripe-Signature`, `X-Slack-Signature`), and emits CycloneDX 1.6 CBOMs + SARIF v2.1.0.

Repo & full JSON/Markdown leaderboard: https://github.com/notnotdurgesh/pqtrace
Live interactive leaderboard: https://notnotdurgesh.github.io/pqtrace/site/
```

### `r/devops`
**Title:** `We audited 33 Docker base images against 21 APIs for silent post-quantum TLS downgrades—and built an auto-fixer (`pqtrace`)`
```text
If your services run on `node:20-slim`, `golang:1.23-alpine`, `debian:bookworm-slim`, `alpine:3.21`, `ubuntu:24.04`, or `eclipse-temurin:21-jre-noble`, outbound TLS calls to OpenAI/Anthropic/AWS/Cloudflare are likely silently downgrading from `X25519MLKEM768` to classical `X25519`.

Using `pqtrace` across 693 container × API pairs:
- `node:20-slim` -> 17/17 silent downgrades | `node:22.20-slim` -> 17/17 `X25519MLKEM768`
- `golang:1.23-alpine` -> 17/17 silent downgrades | `golang:1.24-alpine` -> 17/17 `X25519MLKEM768`
- `debian:bookworm-slim` -> 15/15 silent downgrades | `debian:trixie-slim` -> 15/15 `X25519MLKEM768`
- `alpine:3.20` / `3.21` -> silent downgrades | `alpine:3.22` / `3.24` -> `X25519MLKEM768`

You can scan your Dockerfiles + AWS ALB/CloudFront Terraform configs and generate diffs automatically:
  pqtrace fix-repo . --diff
  pqtrace docker-audit node:20-slim --target api.openai.com:443

Also ships with a GitHub Action (`action/action.yml`), Helm chart (`charts/pqtrace-agent`), CycloneDX 1.6 CBOM / SARIF export, and local Control Plane dashboard (`pqtrace server`).

Repo: https://github.com/notnotdurgesh/pqtrace
Enterprise Pilot inquiries: durgesh.coco@gmail.com
```
