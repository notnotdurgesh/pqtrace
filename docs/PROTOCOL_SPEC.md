# Wire & Protocol Parsing Specification (`pqtrace-core`)

## 1. Sequence-Aware TCP Handshake Reassembly

A TLS 1.3 `ClientHello` offering `X25519MLKEM768` (`0x11EC`) adds ~1,176 bytes of key share payload, pushing the full record to **1,500–1,950 bytes** (> 1,460-byte Ethernet/TCP MSS). `pqtrace-core::reassembly` MUST reassemble segments before parsing TLS handshakes.

### Flow Anchoring & Sequence Arithmetic
- Each unidirectional TCP stream is keyed by `(src_ip, src_port, dst_ip, dst_port)`.
- When `SYN` (`flags & 0x02 != 0`) is observed:
  - `base_seq = tcp_seq.wrapping_add(1)` (handles standard empty `SYN` where first payload arrives on `ACK` at `ISN + 1`, **and** TCP Fast Open `SYN` packets carrying payload where data also starts at `ISN + 1` in TCP sequence space!).
- If a capture starts mid-handshake without `SYN` (synthetic/raw streams), the first data packet initializes `base_seq = tcp_seq`.
- Relative byte offset: `offset = tcp_seq.wrapping_sub(base_seq) as usize`.
- Bounded capacity: `MAX_FLOW_BYTES = 16_384` (16 KiB). Segments with `offset >= MAX_FLOW_BYTES` are ignored; overlapping segments are clipped to remaining capacity.
- Out-of-order & duplicate segments: tracked via a per-byte presence bitmask (`[bool; 16384]` or `Vec<u8>` + bitmap). Duplicate retransmissions do not corrupt or duplicate bytes.
- Contiguous prefix extraction: `contiguous_prefix()` returns `&buf[..contiguous_len]` up to the first unreceived gap. Once a complete TLS record (`5 + record_len`) is available in the contiguous prefix, the TLS parser consumes it and advances `consumed`.

---

## 2. TLS 1.2 / 1.3 Wire Parser (`pqtrace-core::tls`)

### Record & Handshake Framing
- TLS Record Header (5 bytes): `content_type (u8 == 0x16 Handshake)`, `legacy_record_version (u16)`, `record_length (u16)`.
- Handshake Message Header (4 bytes): `msg_type (u8)`, `length (u24)`.
  - `0x01`: `ClientHello`
  - `0x02`: `ServerHello` (or `HelloRetryRequest`)
  - `0x0c`: `ServerKeyExchange` (TLS 1.2 ECDHE fallback)

### Asymmetric `key_share` (`0x0033`) Parsing
- **`ClientHello` (`KeyShareClientHello`)**:
  ```text
  u16 client_shares_length
  repeat until client_shares_length exhausted:
      u16 group
      u16 key_exchange_length
      [u8; key_exchange_length] key_exchange
  ```
- **`ServerHello` (`KeyShareServerHello`)**:
  - **NO outer 2-byte vector length prefix!**
  ```text
  u16 group
  u16 key_exchange_length
  [u8; key_exchange_length] key_exchange
  ```
- **`HelloRetryRequest` (`KeyShareHelloRetryRequest`)**:
  - Detected when `ServerHello.random == CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C`.
  - Extension `0x0033` is **only** `u16 selected_group` (no `key_exchange_length`, no opaque key bytes).

### Encrypted Client Hello (ECH — `0xfe0d`)
- If `ClientHello` contains extension `0xfe0d` (`encrypted_client_hello`), the parser sets `ech_detected = true` and marks the plaintext `server_name` (`0x0000`) as `outer_sni_only = true`.
- Policy & CBOM components MUST distinguish outer ECH cover domains (e.g., `cloudflare-ech.com`) from unencrypted inner SNIs and never falsely flag an ECH connection's outer SNI as the application endpoint downgrade target.

---

## 3. IANA `NamedGroup` & NSA `PP-26-4956` Classification

| Hex Code | Name | Posture | NSA PP-26-4956 Priority | NIST PQ Level |
|---|---|---|---|---|
| `0x11EC` | `X25519MLKEM768` | `HybridPostQuantum` | Compliant (RFC 10024) | 3 (Hybrid) |
| `0x11EB` | `SecP256r1MLKEM768` | `HybridPostQuantum` | Compliant (RFC 10024) | 3 (Hybrid) |
| `0x11ED` | `SecP384r1MLKEM1024` | `HybridPostQuantum` | Compliant (RFC 10024 / CNSA 2.0) | 5 (Hybrid) |
| `0x0200` | `MLKEM512` | `PurePostQuantum` | Compliant | 1 |
| `0x0201` | `MLKEM768` | `PurePostQuantum` | Compliant | 3 |
| `0x0202` | `MLKEM1024` | `PurePostQuantum` | Compliant (CNSA 2.0) | 5 |
| `0x001D` | `x25519` | `Priority1EccExit` | **Exit Priority #1** | 0 |
| `0x0017` | `secp256r1` (P-256) | `Priority1EccExit` | **Exit Priority #1** | 0 |
| `0x0018` | `secp384r1` (P-384) | `LegacyClassical` | Legacy Exit | 0 |
| `0x0019` | `secp521r1` (P-521) | `LegacyClassical` | Legacy Exit | 0 |
| Other / TLS 1.2 RSA | Classical | `LegacyClassical` | Legacy Exit | 0 |

### Handshake Bloat & MTU Warning
- Standard Ethernet MTU = 1,500B; TCP MSS = 1,460B.
- `X25519MLKEM768` adds ~1,176B to `ClientHello` and ~1,088B to `ServerHello`.
- Any `ClientHello` or `ServerHello` exceeding `1,460` bytes is tagged `exceeds_single_mss = true` with an informational latency/middlebox MTU advisory (`PQTRACE-005`).

---

## 4. HTTP/1.1 & HTTP/2 (`h2`) Auth Header Classification (`pqtrace-core::http_auth`)

- **HTTP/1.1**: Parses request/response header lines until `\r\n\r\n`.
- **HTTP/2 (`h2`)**: Scans 9-byte HTTP/2 frames (`length: u24`, `type: u8`, `flags: u8`, `stream_id: u31`) skipping optional connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`), optional `PAD_LENGTH` / `PRIORITY` fields, and decodes HPACK `HEADERS` (`0x01`) + `CONTINUATION` (`0x09`) blocks (supporting indexed header fields, literal with/without indexing, and RFC 7541 Huffman-encoded strings).
- **JWT Classification**:
  - Matches `authorization: bearer <seg0>.<seg1>.<seg2>`.
  - Base64url-decodes **ONLY `seg0`**. `seg1` (claims/PII) and `seg2` (signature) are discarded immediately and never stored.
  - `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964) -> `QuantumSafe`
  - `ES256`, `ES384`, `ES512`, `EdDSA`, `RS256`, `PS256` -> `QuantumVulnerable`
  - `HS256`, `HS384`, `HS512` -> `SafeSymmetric` (Note: flagged if asymmetric confusion suspected on JWKS side)
- **Webhook Suppression**:
  - `x-hub-signature-256` (GitHub), `stripe-signature` (Stripe), `x-slack-signature` (Slack) -> `SafeSymmetric` (`suppressed_safe = true`).
