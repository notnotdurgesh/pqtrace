# CBOM, SARIF, and Metrics Specification

## 1. CycloneDX 1.6 CBOM (`bom-1.6.schema.json`)

`pqtrace-cbom` emits valid CycloneDX 1.6 JSON documents (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`).

### Component Mapping
Every observed cryptographic asset is represented with `"type": "cryptographic-asset"`:
1. **Algorithm Components** (`assetType: "algorithm"`):
   - Key exchange / KEM (`primitive: "kem"` or `"key-agreement"`, `parameterSet`, `cryptoFunctions: ["encapsulate", "decapsulate"]` or `["keygen"]`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`: `0`, `1`, `3`, or `5`).
   - JWT Signing Algorithms (`primitive: "signature"`, e.g. `ML-DSA-65` -> `nistQuantumSecurityLevel: 3`, `ES256` -> `0`).
   - Symmetric Webhooks (`primitive: "mac"`, `HMAC-SHA256` -> `classicalSecurityLevel: 256`, `nistQuantumSecurityLevel: 1` under Grover's bound).
2. **Protocol Components** (`assetType: "protocol"`):
   - One entry per `(container_image, sni, negotiated_group)` session (`type: "tls"`, `version: "1.3"` or `"1.2"`), linked via `dependencies` to its underlying algorithm `bom-ref`.
   - Carries `properties` metadata for `pqtrace:verdict`, `pqtrace:remote_supports_pqc`, `pqtrace:ech_detected`, `pqtrace:remediation`, and `pqtrace:exceeds_single_mss`.

---

## 2. GitHub SARIF v2.1.0 Rules

| Rule ID | Level | Trigger |
|---|---|---|
| `PQTRACE-001` | `error` | `SILENT_CLIENT_DOWNGRADE`: Client negotiated classical group while target SNI supports RFC 10024 PQC (`X25519MLKEM768` / `ML-KEM`). |
| `PQTRACE-002` | `warning` | `PRIORITY1_ECC_EXIT`: Negotiated `X25519` or `P-256` (NSA `PP-26-4956` Exit Priority #1), remote PQC support unknown/absent. |
| `PQTRACE-003` | `warning` | `LEGACY_CLASSICAL`: Negotiated TLS 1.2, RSA key exchange, or `P-384` without hybrid PQC. |
| `PQTRACE-004` | `warning` | `QUANTUM_VULNERABLE_JWT`: Observed `Authorization: Bearer` JWT signed with `ES256`, `EdDSA`, or `RS256`. |
| `PQTRACE-005` | `note` | `HANDSHAKE_MTU_BLOAT`: TLS handshake exceeded 1,460-byte single TCP MSS (`X25519MLKEM768` fragmentation latency risk). |
| `PQTRACE-006` | `note` | `ECH_OUTER_SNI_ONLY`: Encrypted Client Hello (`0xfe0d`) detected; SNI reflects public cover domain. |

---

## 3. Prometheus Text Exposition Metrics

- `pqtrace_tls_handshakes_total{posture,group,verdict}` (counter)
- `pqtrace_silent_downgrades_total{sni,runtime}` (counter)
- `pqtrace_handshake_mtu_bloat_total{direction}` (counter)
- `pqtrace_auth_tokens_total{alg,posture}` (counter)
- `pqtrace_webhooks_suppressed_total{provider}` (counter)
