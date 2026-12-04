# State of Container PQC Downgrades (`pqtrace` Matrix)

- **Total Container/Target Pairs Audited**: 8
- **Quantum-Safe (`X25519MLKEM768` / Hybrid PQC)**: 6
- **Silent Client Downgrades (NSA PP-26-4956 Priority #1 Exposure)**: 2

| Image | Target | Negotiated Group | Remote PQC | Verdict | Remediation |
|---|---|---|---|---|---|
| `node:20-slim` | `api.openai.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:20-slim` | `api.anthropic.com:443` | `X25519` | true | `SilentClientDowngrade` | Upgrade node:20-slim (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768). |
| `node:22.20-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `node:22.20-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `python:3.12-slim` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.openai.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
| `golang:1.24-alpine` | `api.anthropic.com:443` | `X25519MLKEM768` | true | `QuantumSafe` | - |
