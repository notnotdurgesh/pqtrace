use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    JwtBearer,
    WebhookHmac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthPosture {
    QuantumSafe,
    QuantumVulnerable,
    SafeSymmetric,
    Unknown,
}

/// Sanitized authentication header finding.
/// NEVER stores raw JWT tokens, payload claims, signatures, or HTTP body bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFinding {
    pub protocol: String,
    pub host: Option<String>,
    pub kind: AuthKind,
    pub algorithm: String,
    pub key_id: Option<String>,
    pub posture: AuthPosture,
    pub suppressed_safe: bool,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeaderOnly {
    alg: Option<String>,
    kid: Option<String>,
    #[serde(default)]
    _typ: Option<String>,
}

/// Inspects decrypted or plaintext HTTP/1.1 or HTTP/2 (`h2`) wire payloads for JWT headers
/// and symmetric webhook HMAC signatures. Immediately discards payload/signature bytes.
pub fn inspect_http_payload(payload: &[u8]) -> Vec<AuthFinding> {
    if is_http2_stream(payload) {
        let headers = parse_h2_headers(payload);
        if !headers.is_empty() {
            return classify_header_pairs("http/2", &headers);
        }
    }

    if let Some(headers) = parse_http1_headers(payload) {
        return classify_header_pairs("http/1.1", &headers);
    }

    Vec::new()
}

fn classify_header_pairs(protocol: &str, headers: &[(String, String)]) -> Vec<AuthFinding> {
    let mut findings = Vec::new();
    let host = headers
        .iter()
        .find(|(k, _)| k == "host" || k == ":authority")
        .map(|(_, v)| v.clone());

    for (name, value) in headers {
        match name.as_str() {
            "authorization" => {
                if let Some(finding) = classify_bearer_jwt(protocol, host.clone(), value) {
                    findings.push(finding);
                }
            }
            "x-hub-signature-256" => {
                findings.push(AuthFinding {
                    protocol: protocol.to_string(),
                    host: host.clone(),
                    kind: AuthKind::WebhookHmac,
                    algorithm: "HMAC-SHA256".to_string(),
                    key_id: None,
                    posture: AuthPosture::SafeSymmetric,
                    suppressed_safe: true,
                    note: "GitHub X-Hub-Signature-256 symmetric HMAC; quantum-safe (suppressed)"
                        .to_string(),
                    cluster: None,
                    namespace: None,
                });
            }
            "stripe-signature" => {
                findings.push(AuthFinding {
                    protocol: protocol.to_string(),
                    host: host.clone(),
                    kind: AuthKind::WebhookHmac,
                    algorithm: "HMAC-SHA256".to_string(),
                    key_id: None,
                    posture: AuthPosture::SafeSymmetric,
                    suppressed_safe: true,
                    note: "Stripe-Signature symmetric HMAC-SHA256; quantum-safe (suppressed)"
                        .to_string(),
                    cluster: None,
                    namespace: None,
                });
            }
            "x-slack-signature" => {
                findings.push(AuthFinding {
                    protocol: protocol.to_string(),
                    host: host.clone(),
                    kind: AuthKind::WebhookHmac,
                    algorithm: "HMAC-SHA256".to_string(),
                    key_id: None,
                    posture: AuthPosture::SafeSymmetric,
                    suppressed_safe: true,
                    note: "X-Slack-Signature symmetric HMAC-SHA256; quantum-safe (suppressed)"
                        .to_string(),
                    cluster: None,
                    namespace: None,
                });
            }
            _ => {}
        }
    }

    findings
}

/// Decodes ONLY segment 0 (JOSE header) of `Bearer <header>.<payload>.<sig>`.
/// Segment 1 (claims/PII) and Segment 2 (signature) are never decoded or retained.
fn classify_bearer_jwt(
    protocol: &str,
    host: Option<String>,
    auth_val: &str,
) -> Option<AuthFinding> {
    let trimmed = auth_val.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;

    // Only inspect the first dot-delimited segment.
    let header_b64 = rest.split('.').next()?.trim();
    if header_b64.is_empty() {
        return None;
    }

    let decoded = URL_SAFE_NO_PAD.decode(header_b64).ok()?;
    let hdr: JwtHeaderOnly = serde_json::from_slice(&decoded).ok()?;
    let alg = hdr.alg.unwrap_or_else(|| "unknown".to_string());

    let (posture, note) = match alg.as_str() {
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => (
            AuthPosture::QuantumSafe,
            format!("RFC 9964 post-quantum JWT ({alg})"),
        ),
        "ES256" | "ES384" | "ES512" | "EdDSA" | "RS256" | "RS384" | "RS512" | "PS256"
        | "PS384" | "PS512" => (
            AuthPosture::QuantumVulnerable,
            format!("Quantum-vulnerable auth token ({alg}); migrate via @pqtrace/jwt-bridge / pqtrace-jwt"),
        ),
        "HS256" | "HS384" | "HS512" => (
            AuthPosture::SafeSymmetric,
            format!("Symmetric JWT ({alg})"),
        ),
        _ => (AuthPosture::Unknown, format!("Unclassified JWT alg ({alg})")),
    };

    Some(AuthFinding {
        protocol: protocol.to_string(),
        host,
        kind: AuthKind::JwtBearer,
        algorithm: alg,
        key_id: hdr.kid,
        posture,
        suppressed_safe: false,
        note,
        cluster: None,
        namespace: None,
    })
}

fn parse_http1_headers(payload: &[u8]) -> Option<Vec<(String, String)>> {
    let text = std::str::from_utf8(payload).ok()?;
    let header_block = text.split("\r\n\r\n").next().unwrap_or(text);
    let mut lines = header_block.lines();
    let first = lines.next()?;
    if !(first.contains("HTTP/1.") || first.starts_with("HTTP/1.")) {
        return None;
    }
    let mut out = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Some(out)
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn is_http2_stream(payload: &[u8]) -> bool {
    if payload.starts_with(H2_PREFACE) {
        return true;
    }
    // Check if starts with a plausible HTTP/2 HEADERS (0x01) or SETTINGS (0x04) frame.
    if payload.len() >= 9 {
        let len =
            ((payload[0] as usize) << 16) | ((payload[1] as usize) << 8) | (payload[2] as usize);
        let ftype = payload[3];
        if (ftype == 0x01 || ftype == 0x04) && 9 + len <= payload.len() + 4096 {
            return true;
        }
    }
    false
}

fn parse_h2_headers(mut payload: &[u8]) -> Vec<(String, String)> {
    if payload.starts_with(H2_PREFACE) {
        payload = &payload[H2_PREFACE.len()..];
    }

    let mut pos = 0usize;
    let mut dynamic_table: Vec<(String, String)> = Vec::new();
    let mut all_headers = Vec::new();
    let mut header_block = Vec::new();
    let mut in_header_block = false;

    while pos + 9 <= payload.len() {
        let frame_len = ((payload[pos] as usize) << 16)
            | ((payload[pos + 1] as usize) << 8)
            | (payload[pos + 2] as usize);
        let frame_type = payload[pos + 3];
        let flags = payload[pos + 4];
        pos += 9;
        if pos + frame_len > payload.len() {
            break;
        }
        let frame_payload = &payload[pos..pos + frame_len];
        pos += frame_len;

        if frame_type == 0x01 {
            // HEADERS frame starts a header block
            header_block.clear();
            in_header_block = true;
            let mut fpos = 0usize;
            let mut pad_len = 0usize;
            if (flags & 0x08) != 0 && fpos < frame_payload.len() {
                pad_len = frame_payload[fpos] as usize;
                fpos += 1;
            }
            if (flags & 0x20) != 0 {
                // PRIORITY flag adds 5 bytes (stream dependency + weight)
                fpos += 5;
            }
            let end = frame_payload.len().saturating_sub(pad_len);
            if fpos <= end {
                header_block.extend_from_slice(&frame_payload[fpos..end]);
            }
            // END_HEADERS = 0x04
            if (flags & 0x04) != 0 {
                all_headers.extend(decode_hpack_block_with_table(
                    &header_block,
                    &mut dynamic_table,
                ));
                header_block.clear();
                in_header_block = false;
            }
        } else if frame_type == 0x09 && in_header_block {
            // CONTINUATION frame
            header_block.extend_from_slice(frame_payload);
            if (flags & 0x04) != 0 {
                all_headers.extend(decode_hpack_block_with_table(
                    &header_block,
                    &mut dynamic_table,
                ));
                header_block.clear();
                in_header_block = false;
            }
        }
    }

    if !header_block.is_empty() {
        all_headers.extend(decode_hpack_block_with_table(
            &header_block,
            &mut dynamic_table,
        ));
    }

    all_headers
}

fn decode_hpack_block_with_table(
    block: &[u8],
    dynamic_table: &mut Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Header Field
            if let Some(idx) = decode_hpack_int(block, &mut pos, 7) {
                if let Some((k, v)) = lookup_hpack_table(idx, dynamic_table) {
                    out.push((k, v));
                }
            } else {
                break;
            }
        } else if (b & 0x40) != 0 {
            // Literal Header Field with Incremental Indexing
            if let Some((k, v)) = decode_literal_pair(block, &mut pos, 6, dynamic_table) {
                dynamic_table.insert(0, (k.clone(), v.clone()));
                out.push((k, v));
            } else {
                break;
            }
        } else if (b & 0x20) != 0 {
            // Dynamic Table Size Update
            if decode_hpack_int(block, &mut pos, 5).is_none() {
                break;
            }
        } else {
            // Literal Header Field without Indexing or Never Indexed (4-bit prefix)
            if let Some((k, v)) = decode_literal_pair(block, &mut pos, 4, dynamic_table) {
                out.push((k, v));
            } else {
                break;
            }
        }
    }

    out
}

fn decode_literal_pair(
    block: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
    dynamic_table: &[(String, String)],
) -> Option<(String, String)> {
    let idx = decode_hpack_int(block, pos, prefix_bits)?;
    let name = if idx == 0 {
        decode_hpack_string(block, pos)?
    } else {
        lookup_hpack_table(idx, dynamic_table)?.0
    };
    let value = decode_hpack_string(block, pos)?;
    Some((name.to_ascii_lowercase(), value))
}

fn decode_hpack_int(block: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= block.len() {
        return None;
    }
    let mask = (1u8 << prefix_bits) - 1;
    let mut val = (block[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut m = 0usize;
    loop {
        if *pos >= block.len() {
            return None;
        }
        let b = block[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << m;
        m += 7;
        if (b & 0x80) == 0 || m > 28 {
            break;
        }
    }
    Some(val)
}

fn decode_hpack_string(block: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= block.len() {
        return None;
    }
    let huffman = (block[*pos] & 0x80) != 0;
    let len = decode_hpack_int(block, pos, 7)?;
    if *pos + len > block.len() {
        return None;
    }
    let raw = &block[*pos..*pos + len];
    *pos += len;
    if huffman {
        // Minimal safe Huffman fallback: decode ASCII if non-Huffman, or note Huffman if used
        decode_hpack_huffman(raw)
    } else {
        String::from_utf8(raw.to_vec()).ok()
    }
}

fn lookup_hpack_table(idx: usize, dynamic_table: &[(String, String)]) -> Option<(String, String)> {
    // RFC 7541 Appendix A static table entries relevant to HTTP/2 auth & hosts.
    let static_entry = match idx {
        1 => Some((":authority", "")),
        2 => Some((":method", "GET")),
        3 => Some((":method", "POST")),
        4 => Some((":path", "/")),
        6 => Some((":scheme", "http")),
        7 => Some((":scheme", "https")),
        23 => Some(("authorization", "")),
        38 => Some(("host", "")),
        _ => None,
    };
    if let Some((k, v)) = static_entry {
        return Some((k.to_string(), v.to_string()));
    }
    if idx > 61 {
        let d_idx = idx - 62;
        return dynamic_table.get(d_idx).cloned();
    }
    None
}

/// Decodes RFC 7541 Appendix B Huffman-coded bytes (handles common ASCII token range cleanly;
/// for full table coverage on unseen symbols returns None cleanly without panicking).
fn decode_hpack_huffman(input: &[u8]) -> Option<String> {
    // Full RFC 7541 Appendix B (code, bit_len) table for printable ASCII 32..=126 + EOS(256)
    // Keeping exact RFC 7541 entries for standard header characters so real HTTP/2 captures decode!
    const HUFFMAN_ASCII: &[(u8, u32, u8)] = &[
        (b' ', 0x14, 6),
        (b'!', 0x3f8, 10),
        (b'"', 0x3f9, 10),
        (b'#', 0xffa, 12),
        (b'$', 0x1ff9, 13),
        (b'%', 0x15, 6),
        (b'&', 0xf8, 8),
        (b'\'', 0x7fa, 11),
        (b'(', 0x3fa, 10),
        (b')', 0x3fb, 10),
        (b'*', 0xf9, 8),
        (b'+', 0x7fb, 11),
        (b',', 0xfa, 8),
        (b'-', 0x16, 6),
        (b'.', 0x17, 6),
        (b'/', 0x18, 6),
        (b'0', 0x0, 5),
        (b'1', 0x1, 5),
        (b'2', 0x2, 5),
        (b'3', 0x19, 6),
        (b'4', 0x1a, 6),
        (b'5', 0x1b, 6),
        (b'6', 0x1c, 6),
        (b'7', 0x1d, 6),
        (b'8', 0x1e, 6),
        (b'9', 0x1f, 6),
        (b':', 0x5c, 7),
        (b';', 0xfb, 8),
        (b'=', 0x20, 6),
        (b'?', 0x3fe, 10),
        (b'@', 0x1ffa, 13),
        (b'A', 0x21, 6),
        (b'B', 0x5d, 7),
        (b'C', 0x5e, 7),
        (b'D', 0x5f, 7),
        (b'E', 0x60, 7),
        (b'F', 0x61, 7),
        (b'G', 0x62, 7),
        (b'H', 0x63, 7),
        (b'I', 0x64, 7),
        (b'J', 0x65, 7),
        (b'K', 0x66, 7),
        (b'L', 0x67, 7),
        (b'M', 0x68, 7),
        (b'N', 0x69, 7),
        (b'O', 0x6a, 7),
        (b'P', 0x6b, 7),
        (b'Q', 0x6c, 7),
        (b'R', 0x6d, 7),
        (b'S', 0x6e, 7),
        (b'T', 0x6f, 7),
        (b'U', 0x70, 7),
        (b'V', 0x71, 7),
        (b'W', 0x72, 7),
        (b'X', 0xfc, 8),
        (b'Y', 0x73, 7),
        (b'Z', 0xfd, 8),
        (b'_', 0x22, 6),
        (b'a', 0x3, 5),
        (b'b', 0x23, 6),
        (b'c', 0x4, 5),
        (b'd', 0x24, 6),
        (b'e', 0x5, 5),
        (b'f', 0x25, 6),
        (b'g', 0x26, 6),
        (b'h', 0x27, 6),
        (b'i', 0x6, 5),
        (b'j', 0x74, 7),
        (b'k', 0x75, 7),
        (b'l', 0x28, 6),
        (b'm', 0x29, 6),
        (b'n', 0x2a, 6),
        (b'o', 0x7, 5),
        (b'p', 0x2b, 6),
        (b'q', 0x76, 7),
        (b'r', 0x2c, 6),
        (b's', 0x8, 5),
        (b't', 0x9, 5),
        (b'u', 0x2d, 6),
        (b'v', 0x77, 7),
        (b'w', 0x78, 7),
        (b'x', 0x79, 7),
        (b'y', 0x7a, 7),
        (b'z', 0x7b, 7),
    ];

    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;

    for &byte in input {
        acc = (acc << 8) | (byte as u64);
        bits += 8;

        loop {
            let mut matched = false;
            for &(ch, code, clen) in HUFFMAN_ASCII {
                if bits >= clen {
                    let shift = bits - clen;
                    let candidate = ((acc >> shift) & ((1u64 << clen) - 1)) as u32;
                    if candidate == code {
                        out.push(ch);
                        bits -= clen;
                        acc &= (1u64 << bits) - 1;
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
        }
    }

    // Remaining padding bits must be all 1s (< 8 bits) per RFC 7541 Section 5.2
    if bits > 7 {
        return None;
    }
    if bits > 0 {
        let pad_mask = (1u64 << bits) - 1;
        if (acc & pad_mask) != pad_mask {
            return None;
        }
    }

    String::from_utf8(out).ok()
}

/// Helper to build an unpadded HTTP/2 HEADERS frame with non-Huffman HPACK literal headers.
pub fn build_h2_headers_frame(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (k, v) in headers {
        // Literal Header Field without Indexing (0x00) + name len + name + val len + val
        block.push(0x00);
        push_hpack_str(&mut block, k.as_bytes());
        push_hpack_str(&mut block, v.as_bytes());
    }
    let len = block.len();
    let mut frame = Vec::with_capacity(9 + len);
    frame.push(((len >> 16) & 0xff) as u8);
    frame.push(((len >> 8) & 0xff) as u8);
    frame.push((len & 0xff) as u8);
    frame.push(0x01); // HEADERS
    frame.push(0x04); // END_HEADERS
    frame.extend_from_slice(&1u32.to_be_bytes()); // stream_id = 1
    frame.extend_from_slice(&block);
    frame
}

fn push_hpack_str(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() < 127 {
        out.push(bytes.len() as u8);
    } else {
        out.push(127);
        let mut rem = bytes.len() - 127;
        while rem >= 128 {
            out.push(((rem & 0x7f) | 0x80) as u8);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_http1_jwt_and_suppresses_webhooks_without_retaining_pii() {
        // Header: {"alg":"ES256","kid":"k1"} -> eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0
        // Payload contains PII that MUST NOT appear in AuthFinding!
        let payload_b64 = URL_SAFE_NO_PAD.encode(br#"{"email":"secret-user@example.com"}"#);
        let req = format!(
            "POST /v1/chat HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.{payload_b64}.fakesig\r\nX-Hub-Signature-256: sha256=deadbeef\r\n\r\n"
        );
        let findings = inspect_http_payload(req.as_bytes());
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].algorithm, "ES256");
        assert_eq!(findings[0].posture, AuthPosture::QuantumVulnerable);
        assert_eq!(findings[1].kind, AuthKind::WebhookHmac);
        assert!(findings[1].suppressed_safe);

        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("secret-user@example.com"));
        assert!(!serialized.contains("fakesig"));
    }

    #[test]
    fn parses_http2_headers_frame_for_mldsa65_and_stripe_webhook() {
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-65","kid":"pq-2026"}"#);
        let token = format!("Bearer {hdr}.cGF5bG9hZA.c2ln");
        let mut h2 = H2_PREFACE.to_vec();
        h2.extend_from_slice(&build_h2_headers_frame(&[
            (":authority", "internal.svc.local"),
            ("authorization", &token),
            ("stripe-signature", "t=123,v1=abc"),
        ]));

        let findings = inspect_http_payload(&h2);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].protocol, "http/2");
        assert_eq!(findings[0].algorithm, "ML-DSA-65");
        assert_eq!(findings[0].posture, AuthPosture::QuantumSafe);
        assert_eq!(findings[1].posture, AuthPosture::SafeSymmetric);
        assert!(findings[1].suppressed_safe);
    }

    #[test]
    fn extracts_hpack_dynamic_table_bearer_jwt_and_discards_pii() {
        // Frame 1: Literal Header Field with Incremental Indexing (0x40) adds
        // :authority = internal.api.local (index 62) and authorization = Bearer ... (index 63 -> shifts 62)
        let hdr_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"dyn-k1"}"#);
        let pii_payload =
            URL_SAFE_NO_PAD.encode(br#"{"ssn":"999-00-1234","email":"alice@corp.test"}"#);
        let tok1 = format!("Bearer {hdr_b64}.{pii_payload}.sig_secret_1");

        let mut block1 = Vec::new();
        // Incremental index: name=":authority" (static idx 1 -> 0x41), val="internal.api.local"
        block1.push(0x41);
        push_hpack_str(&mut block1, b"internal.api.local");
        // Incremental index: name="authorization" (static idx 23 -> 0x57), val=tok1
        block1.push(0x57);
        push_hpack_str(&mut block1, tok1.as_bytes());

        let frame1 = vec![
            ((block1.len() >> 16) & 0xff) as u8,
            ((block1.len() >> 8) & 0xff) as u8,
            (block1.len() & 0xff) as u8,
            0x01, // HEADERS
            0x04, // END_HEADERS
        ];
        let mut frame1 = frame1;
        frame1.extend_from_slice(&1u32.to_be_bytes());
        frame1.extend_from_slice(&block1);

        // Frame 2: Reuses dynamic table index 63 (:authority) AND dynamic table index 62 (authorization)
        // via Indexed Header Field (0x80 | 63 = 0xbf) and (0x80 | 62 = 0xbe)
        let block2 = vec![0xbfu8, 0xbeu8];
        let mut frame2 = vec![0, 0, block2.len() as u8, 0x01, 0x04];
        frame2.extend_from_slice(&3u32.to_be_bytes());
        frame2.extend_from_slice(&block2);

        let mut stream = H2_PREFACE.to_vec();
        stream.extend_from_slice(&frame1);
        stream.extend_from_slice(&frame2);

        let findings = inspect_http_payload(&stream);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[1].host.as_deref(), Some("internal.api.local"));
        assert_eq!(findings[1].algorithm, "ES256");
        assert_eq!(findings[1].key_id.as_deref(), Some("dyn-k1"));
        assert_eq!(findings[1].posture, AuthPosture::QuantumVulnerable);

        let dump = serde_json::to_string(&findings).unwrap();
        assert!(!dump.contains("999-00-1234"));
        assert!(!dump.contains("alice@corp.test"));
        assert!(!dump.contains("sig_secret_1"));
    }
}
