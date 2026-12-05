# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `pqtrace`, `@pqtrace/jwt-bridge`, `pqtrace-jwt`, or the `pqtrace-agent` Helm chart, please report it privately before opening a public issue:

- **Email**: [durgesh.coco@gmail.com](mailto:durgesh.coco@gmail.com?subject=pqtrace%20Security%20Advisory)
- **GitHub Security Advisories**: https://github.com/notnotdurgesh/pqtrace/security/advisories/new

Please include reproduction steps, affected component/version, and potential impact. We aim to acknowledge reports within **48 hours** and coordinate remediation prior to public disclosure.

### Supported Versions

| Component | Supported Versions |
|---|---|
| `pqtrace-cli` / `pqtrace-core` / `pqtrace-server` | `0.2.x` |
| `@pqtrace/jwt-bridge` (npm) | `0.2.x` |
| `pqtrace-jwt` (PyPI) | `0.2.x` |

---

## Security & Privacy Architecture Guarantees

Full threat-model details are maintained in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). Key invariants enforced across every release:

### 1. Zero-PII & Zero-Secret Wire Inspection
- **TLS Handshake Only**: `pqtrace-core` parses only unencrypted TLS handshake records (`ClientHello`, `ServerHello`, `HelloRetryRequest`, `ServerKeyExchange`). Encrypted application data (`0x17`) is ignored.
- **HTTP/1.1 & HTTP/2 (`h2`) Auth Header Minimization**:
  - The Linux eBPF `SSL_write` uprobe (`crates/pqtrace-ebpf`) copies **at most 512 bytes** (`MAX_SSL_HEADER_CHUNK`) per invocation.
  - For `Authorization: Bearer <hdr>.<payload>.<sig>`, `pqtrace-core::http_auth` base64url-decodes **only segment 0 (`hdr`)** to extract `alg` / `kid` / `typ`.
  - JWT payloads (claims/PII), signatures, cookies, and HTTP request/response bodies are **never stored, never logged, and never transmitted** to `pqtrace-server`.

### 2. Active Probe SSRF & Network Guardrails (`pqtrace-probe`)
- **Minimal Handshake Only**: `pqtrace probe` transmits only a single RFC 10024 TLS 1.3 `ClientHello`, reads `ServerHello` / `HelloRetryRequest`, and immediately closes the TCP socket without sending HTTP data.
- **Private / Internal IP Protection**: Loopback (`127.0.0.0/8`, `::1`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`), unspecified, multicast, and IPv6 unique-local (`fc00::/7`) targets are **blocked by default** unless `--probe-private` is explicitly passed.
- **Offline / Air-Gapped Scanning**: `pqtrace scan-pcap --no-active-probe` disables all outbound network connections.
- **24-Hour SNI Cache**: Avoids redundant active probes against the same `(host, port)`.

### 3. RFC 9964 JWT Migration SDK Protections (`@pqtrace/jwt-bridge` & `pqtrace-jwt`)
- **Algorithm Confusion Shield**: `verifyJwtStrict` / `verify_jwt_strict` unconditionally reject `"alg": "none"`, missing `kid`, and symmetric `HS*` algorithms against public JWKS keys, and enforce strict `kid -> kty <-> alg` binding (`AKP` for `ML-DSA-*`, `EC` with matching curve for `ES*`).
- **RFC 9964 Seed-Only Private Keys**: `kty: "AKP"` keys store only the 32-byte FIPS 204 seed in `"priv"`.
- **Public JWKS Sanitization**: `exportPublicJwks()` / `export_public_jwks()` strip `"priv"`, `"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`, `"oth"`, and `"k"` before returning public JWKS documents.
