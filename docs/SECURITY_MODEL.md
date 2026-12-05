# `pqtrace` Security & Privacy Model

## 1. Zero-PII & Zero-Secret Persistence Guarantee

- **TLS Wire Layer**: Inspects only unencrypted TLS handshake records (`ClientHello`, `ServerHello`, `ServerKeyExchange`). Encrypted application data (`0x17`) is never touched by the wire parser.
- **Uprobe / HTTP Auth Layer**:
  - Reads **at most** the first 512 bytes of HTTP headers in eBPF `uprobe` ring buffers.
  - For `Authorization: Bearer <hdr>.<payload>.<sig>`, `pqtrace-core::http_auth` extracts `<hdr>` only up to the first `.` separator, base64url-decodes the JOSE header JSON, reads `alg` / `kid` / `typ`, and immediately drops the raw token string.
  - Token payloads (user IDs, emails, claims), cryptographic signatures, cookies, and HTTP request bodies are **never stored in structs, never logged, and never transmitted to `pqtrace-server`**.

---

## 2. Active Remote Probe Safety Guardrails (`pqtrace-probe`)

- **No HTTP/App Payload**: Sends only a single TLS 1.3 `ClientHello` and reads the server's `ServerHello`, then closes the TCP socket immediately.
- **24-Hour TTL Cache + Rate Limiting**: Prevents repeated probing of the same `(sni, port)`.
- **SSRF / Internal Network Guard**: By default, `pqtrace-probe` refuses to actively probe loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`), or RFC 1918 private destinations unless explicitly permitted with `--probe-private`.
- **Air-Gapped Mode**: `--no-active-probe` disables all outbound network connections for deterministic offline/CI scanning.

---

## 3. eBPF Safety & Least Privilege (`pqtrace-ebpf`)

- **Nonlinear `sk_buff` Protection**: Uses `ctx.load_bytes()` (`bpf_skb_load_bytes`) backed by `PerCpuArray<[u8; 2048]>` rather than unchecked `data`/`data_end` pointer slicing, preventing verifier failures and silent packet drops on GRO/TSO segments.
- **Stack Limit Compliance**: All scratch buffers live in per-CPU maps, keeping eBPF kernel stack frames well below 512 bytes.
- **Capabilities**: Requires `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON` (not unrestricted root where kernel supports granular caps).

---

## 4. JWT Migration SDK Security (`@pqtrace/jwt-bridge` & `pqtrace-jwt`)

- **RFC 9964 Seed-Only Private Keys**: `kty: "AKP"` JWKs store only the 32-byte FIPS 204 seed in `"priv"` and base64url public key in `"pub"`.
- **Algorithm Confusion Shield**:
  1. Unconditionally rejects `"alg": "none"` and missing `kid`.
  2. Looks up the verification key strictly by `kid` from the trusted JWKS set.
  3. Enforces exact key-type <-> algorithm binding:
     - `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` require `jwk.kty == "AKP"` AND `jwk.alg == header.alg`.
     - `ES256` / `ES384` / `ES512` require `jwk.kty == "EC"` with matching curve (`P-256` / `P-384` / `P-521`).
     - `PS256` / `RS256` require `jwk.kty == "RSA"`.
     - Symmetric `HS*` algorithms are **never** accepted when verifying against a public JWKS key.
- **Public JWKS Sanitizer**: `exportPublicJwks()` / `export_public_jwks()` explicitly strips `"priv"`, `"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`, `"oth"`, `"k"` and rejects malformed keys before serialization.

---

## 5. Control Plane API Security & Signed CBOM Attestation (v0.2.0)

- **Bearer API-Key Guard (`--api-key` / `PQTRACE_API_KEY`)**: Protects `POST /v1/telemetry`, `GET /v1/findings`, and `GET /v1/cbom` using constant-time token comparison while keeping `GET /healthz` and `GET /` (client-side dashboard UI) public.
- **Cryptographically Signed CycloneDX 1.6 CBOMs (`--sign-cbom` / `pqtrace verify-cbom`)**:
  - Canonicalizes the unsigned BOM JSON via recursive lexicographic key sorting, computes the SHA-256 canonical digest, and signs with **FIPS 204 `ML-DSA-65`** (`kty: "AKP"`) or **`ES384`** (`kty: "EC"`, `crv: "P-384"`).
  - Offline verification (`pqtrace verify-cbom <cbom.json>`) enforces strict `algorithm` <-> `publicKey.kty` binding, checks SHA-256 digest equality in constant time, and rejects any tampering or algorithm-confusion downgrade.
- **Least-Privilege Linux Attribution (`linux_attr`)**: Reads only `/proc/<pid>/cgroup`, `/proc/<pid>/maps`, `/proc/<pid>/exe`, and container runtime metadata (`docker` / `containerd` labels) to map network flows to container images and TLS library versions without reading application memory or TLS secrets.
