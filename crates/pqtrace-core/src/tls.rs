use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::pqc::{classify_named_group, named_group_name, PqcPosture, STANDARD_TCP_MSS};

/// SHA-256("HelloRetryRequest") magic random bytes defined in RFC 8446 Section 4.1.3.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

#[derive(Debug, Error)]
pub enum TlsParseError {
    #[error("truncated TLS data")]
    Truncated,
    #[error("not a TLS handshake record (content_type={0:#04x})")]
    NotHandshakeRecord(u8),
    #[error("unexpected handshake message type {0:#04x}")]
    UnexpectedHandshakeType(u8),
    #[error("malformed TLS extension or vector length")]
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyShareOffer {
    pub group_id: u16,
    pub group_name: String,
    pub key_exchange_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHelloInfo {
    pub record_bytes: usize,
    pub handshake_bytes: usize,
    pub legacy_version: u16,
    pub sni: Option<String>,
    pub ech_detected: bool,
    pub outer_sni_only: bool,
    pub supported_versions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub key_shares: Vec<KeyShareOffer>,
    pub cipher_suites: Vec<u16>,
    pub exceeds_single_mss: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHelloInfo {
    pub record_bytes: usize,
    pub handshake_bytes: usize,
    pub legacy_version: u16,
    pub negotiated_version: u16,
    pub cipher_suite: u16,
    pub is_hello_retry_request: bool,
    pub selected_group: Option<u16>,
    pub selected_group_name: Option<String>,
    pub key_exchange_len: Option<usize>,
    pub posture: Option<PqcPosture>,
    pub exceeds_single_mss: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParsedHandshake {
    ClientHello(ClientHelloInfo),
    ServerHello(ServerHelloInfo),
    ServerKeyExchangeEcCurve { named_curve: u16 },
    OtherHandshake { msg_type: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeParseOutcome {
    pub consumed: usize,
    pub messages: Vec<ParsedHandshake>,
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, TlsParseError> {
    if *pos + 2 > buf.len() {
        return Err(TlsParseError::Truncated);
    }
    let val = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(val)
}

fn read_u24(buf: &[u8], pos: &mut usize) -> Result<usize, TlsParseError> {
    if *pos + 3 > buf.len() {
        return Err(TlsParseError::Truncated);
    }
    let val =
        ((buf[*pos] as usize) << 16) | ((buf[*pos + 1] as usize) << 8) | (buf[*pos + 2] as usize);
    *pos += 3;
    Ok(val)
}

fn read_slice<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], TlsParseError> {
    if *pos + len > buf.len() {
        return Err(TlsParseError::Truncated);
    }
    let s = &buf[*pos..*pos + len];
    *pos += len;
    Ok(s)
}

/// Parses complete TLS handshake records from a reassembled TCP stream prefix.
/// Stops cleanly when a partial record awaits more TCP segments.
pub fn parse_tls_records_from_stream(stream: &[u8]) -> HandshakeParseOutcome {
    let mut pos = 0usize;
    let mut messages = Vec::new();

    while pos + 5 <= stream.len() {
        let content_type = stream[pos];
        let _record_ver = u16::from_be_bytes([stream[pos + 1], stream[pos + 2]]);
        let rec_len = u16::from_be_bytes([stream[pos + 3], stream[pos + 4]]) as usize;

        if content_type != 0x16 {
            // Not a TLS handshake record (e.g., ApplicationData 0x17 or Alert 0x15 or HTTP traffic).
            break;
        }
        if pos + 5 + rec_len > stream.len() {
            // Incomplete TLS record: wait for remaining TCP segments.
            break;
        }

        let record_bytes = 5 + rec_len;
        let rec_payload = &stream[pos + 5..pos + record_bytes];
        let mut hpos = 0usize;
        while hpos + 4 <= rec_payload.len() {
            let msg_type = rec_payload[hpos];
            let msg_len = ((rec_payload[hpos + 1] as usize) << 16)
                | ((rec_payload[hpos + 2] as usize) << 8)
                | (rec_payload[hpos + 3] as usize);
            if hpos + 4 + msg_len > rec_payload.len() {
                break;
            }
            let msg_slice = &rec_payload[hpos..hpos + 4 + msg_len];
            match msg_type {
                0x01 => {
                    if let Ok(mut ch) = parse_client_hello(msg_slice) {
                        ch.record_bytes = record_bytes;
                        ch.exceeds_single_mss = record_bytes > STANDARD_TCP_MSS;
                        messages.push(ParsedHandshake::ClientHello(ch));
                    }
                }
                0x02 => {
                    if let Ok(mut sh) = parse_server_hello(msg_slice) {
                        sh.record_bytes = record_bytes;
                        sh.exceeds_single_mss = record_bytes > STANDARD_TCP_MSS;
                        messages.push(ParsedHandshake::ServerHello(sh));
                    }
                }
                0x0c => {
                    if let Some(curve) = parse_server_key_exchange_ec_curve(msg_slice) {
                        messages
                            .push(ParsedHandshake::ServerKeyExchangeEcCurve { named_curve: curve });
                    }
                }
                other => {
                    messages.push(ParsedHandshake::OtherHandshake { msg_type: other });
                }
            }
            hpos += 4 + msg_len;
        }

        pos += record_bytes;
    }

    HandshakeParseOutcome {
        consumed: pos,
        messages,
    }
}

/// Parses a single TLS `ClientHello` handshake message (starting at msg_type `0x01`).
pub fn parse_client_hello(msg: &[u8]) -> Result<ClientHelloInfo, TlsParseError> {
    if msg.len() < 4 {
        return Err(TlsParseError::Truncated);
    }
    if msg[0] != 0x01 {
        return Err(TlsParseError::UnexpectedHandshakeType(msg[0]));
    }
    let mut pos = 1usize;
    let body_len = read_u24(msg, &mut pos)?;
    if pos + body_len > msg.len() {
        return Err(TlsParseError::Truncated);
    }
    let body = &msg[pos..pos + body_len];
    let mut bpos = 0usize;

    let legacy_version = read_u16(body, &mut bpos)?;
    let _random = read_slice(body, &mut bpos, 32)?;

    let session_id_len = *read_slice(body, &mut bpos, 1)?.first().unwrap() as usize;
    let _session_id = read_slice(body, &mut bpos, session_id_len)?;

    let cs_len = read_u16(body, &mut bpos)? as usize;
    if !cs_len.is_multiple_of(2) {
        return Err(TlsParseError::Malformed);
    }
    let cs_bytes = read_slice(body, &mut bpos, cs_len)?;
    let cipher_suites = cs_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();

    let comp_len = *read_slice(body, &mut bpos, 1)?.first().unwrap() as usize;
    let _comp = read_slice(body, &mut bpos, comp_len)?;

    let mut sni = None;
    let mut ech_detected = false;
    let mut supported_versions = Vec::new();
    let mut supported_groups = Vec::new();
    let mut key_shares = Vec::new();

    if bpos < body.len() {
        let ext_total_len = read_u16(body, &mut bpos)? as usize;
        let ext_end = (bpos + ext_total_len).min(body.len());
        while bpos + 4 <= ext_end {
            let ext_type = read_u16(body, &mut bpos)?;
            let ext_len = read_u16(body, &mut bpos)? as usize;
            let ext_data = read_slice(body, &mut bpos, ext_len)?;

            match ext_type {
                EXT_SERVER_NAME => {
                    if let Some(name) = parse_sni_extension(ext_data) {
                        sni = Some(name);
                    }
                }
                EXT_SUPPORTED_GROUPS => {
                    supported_groups = parse_supported_groups_extension(ext_data)?;
                }
                EXT_SUPPORTED_VERSIONS => {
                    supported_versions = parse_client_supported_versions(ext_data)?;
                }
                EXT_KEY_SHARE => {
                    // KeyShareClientHello has a 2-byte outer vector length prefix!
                    key_shares = parse_client_key_share(ext_data)?;
                }
                EXT_ENCRYPTED_CLIENT_HELLO => {
                    ech_detected = true;
                }
                _ => {}
            }
        }
    }

    let outer_sni_only = ech_detected && sni.is_some();
    let handshake_bytes = 4 + body_len;

    Ok(ClientHelloInfo {
        record_bytes: handshake_bytes + 5,
        handshake_bytes,
        legacy_version,
        sni,
        ech_detected,
        outer_sni_only,
        supported_versions,
        supported_groups,
        key_shares,
        cipher_suites,
        exceeds_single_mss: (handshake_bytes + 5) > STANDARD_TCP_MSS,
    })
}

/// Parses a single TLS `ServerHello` or `HelloRetryRequest` handshake message (`0x02`).
pub fn parse_server_hello(msg: &[u8]) -> Result<ServerHelloInfo, TlsParseError> {
    if msg.len() < 4 {
        return Err(TlsParseError::Truncated);
    }
    if msg[0] != 0x02 {
        return Err(TlsParseError::UnexpectedHandshakeType(msg[0]));
    }
    let mut pos = 1usize;
    let body_len = read_u24(msg, &mut pos)?;
    if pos + body_len > msg.len() {
        return Err(TlsParseError::Truncated);
    }
    let body = &msg[pos..pos + body_len];
    let mut bpos = 0usize;

    let legacy_version = read_u16(body, &mut bpos)?;
    let random = read_slice(body, &mut bpos, 32)?;
    let is_hrr = random == HELLO_RETRY_REQUEST_RANDOM;

    let session_id_len = *read_slice(body, &mut bpos, 1)?.first().unwrap() as usize;
    let _session_id = read_slice(body, &mut bpos, session_id_len)?;

    let cipher_suite = read_u16(body, &mut bpos)?;
    let _compression_method = read_slice(body, &mut bpos, 1)?;

    let mut negotiated_version = legacy_version;
    let mut selected_group = None;
    let mut key_exchange_len = None;

    if bpos < body.len() {
        let ext_total_len = read_u16(body, &mut bpos)? as usize;
        let ext_end = (bpos + ext_total_len).min(body.len());
        while bpos + 4 <= ext_end {
            let ext_type = read_u16(body, &mut bpos)?;
            let ext_len = read_u16(body, &mut bpos)? as usize;
            let ext_data = read_slice(body, &mut bpos, ext_len)?;

            match ext_type {
                EXT_SUPPORTED_VERSIONS => {
                    if ext_data.len() >= 2 {
                        negotiated_version = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    }
                }
                EXT_KEY_SHARE => {
                    if is_hrr {
                        // KeyShareHelloRetryRequest is ONLY 2 bytes: NamedGroup.
                        selected_group = Some(parse_hrr_key_share(ext_data)?);
                        key_exchange_len = Some(0);
                    } else {
                        // KeyShareServerHello is a SINGLE KeyShareEntry (no 2-byte outer vector length!).
                        let (group, klen) = parse_server_key_share(ext_data)?;
                        selected_group = Some(group);
                        key_exchange_len = Some(klen);
                    }
                }
                _ => {}
            }
        }
    }

    let posture = selected_group.map(classify_named_group);
    let selected_group_name = selected_group.map(|g| named_group_name(g).to_string());
    let handshake_bytes = 4 + body_len;

    Ok(ServerHelloInfo {
        record_bytes: handshake_bytes + 5,
        handshake_bytes,
        legacy_version,
        negotiated_version,
        cipher_suite,
        is_hello_retry_request: is_hrr,
        selected_group,
        selected_group_name,
        key_exchange_len,
        posture,
        exceeds_single_mss: (handshake_bytes + 5) > STANDARD_TCP_MSS,
    })
}

/// Parses `KeyShareClientHello` (extension `0x0033` inside `ClientHello`), which has a
/// 2-byte outer `client_shares` length prefix before the list of `KeyShareEntry` records.
pub fn parse_client_key_share(ext_data: &[u8]) -> Result<Vec<KeyShareOffer>, TlsParseError> {
    let mut pos = 0usize;
    let total_len = read_u16(ext_data, &mut pos)? as usize;
    if pos + total_len > ext_data.len() {
        return Err(TlsParseError::Truncated);
    }
    let slice = &ext_data[pos..pos + total_len];
    let mut spos = 0usize;
    let mut shares = Vec::new();
    while spos + 4 <= slice.len() {
        let group_id = read_u16(slice, &mut spos)?;
        let klen = read_u16(slice, &mut spos)? as usize;
        let _key = read_slice(slice, &mut spos, klen)?;
        shares.push(KeyShareOffer {
            group_id,
            group_name: named_group_name(group_id).to_string(),
            key_exchange_len: klen,
        });
    }
    Ok(shares)
}

/// Parses `KeyShareServerHello` (extension `0x0033` inside `ServerHello`), which is a single
/// `KeyShareEntry` with NO outer 2-byte vector length prefix.
pub fn parse_server_key_share(ext_data: &[u8]) -> Result<(u16, usize), TlsParseError> {
    let mut pos = 0usize;
    let group_id = read_u16(ext_data, &mut pos)?;
    let klen = read_u16(ext_data, &mut pos)? as usize;
    let _key = read_slice(ext_data, &mut pos, klen)?;
    Ok((group_id, klen))
}

/// Parses `KeyShareHelloRetryRequest` (extension `0x0033` inside HRR), which is a single `u16`.
pub fn parse_hrr_key_share(ext_data: &[u8]) -> Result<u16, TlsParseError> {
    if ext_data.len() < 2 {
        return Err(TlsParseError::Truncated);
    }
    Ok(u16::from_be_bytes([ext_data[0], ext_data[1]]))
}

/// Extracts named curve from TLS 1.2 `ServerKeyExchange` (`0x0c`) when `curve_type == 0x03` (`named_curve`).
pub fn parse_server_key_exchange_ec_curve(msg: &[u8]) -> Option<u16> {
    if msg.len() < 7 || msg[0] != 0x0c {
        return None;
    }
    let body = &msg[4..];
    if body.len() >= 3 && body[0] == 0x03 {
        Some(u16::from_be_bytes([body[1], body[2]]))
    } else {
        None
    }
}

fn parse_sni_extension(ext_data: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let list_len = read_u16(ext_data, &mut pos).ok()? as usize;
    let end = (pos + list_len).min(ext_data.len());
    while pos + 3 <= end {
        let name_type = ext_data[pos];
        pos += 1;
        let name_len = read_u16(ext_data, &mut pos).ok()? as usize;
        let bytes = read_slice(ext_data, &mut pos, name_len).ok()?;
        if name_type == 0x00 {
            return String::from_utf8(bytes.to_vec()).ok();
        }
    }
    None
}

fn parse_supported_groups_extension(ext_data: &[u8]) -> Result<Vec<u16>, TlsParseError> {
    let mut pos = 0usize;
    let len = read_u16(ext_data, &mut pos)? as usize;
    if !len.is_multiple_of(2) || pos + len > ext_data.len() {
        return Err(TlsParseError::Malformed);
    }
    let slice = &ext_data[pos..pos + len];
    Ok(slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect())
}

fn parse_client_supported_versions(ext_data: &[u8]) -> Result<Vec<u16>, TlsParseError> {
    if ext_data.is_empty() {
        return Err(TlsParseError::Truncated);
    }
    let len = ext_data[0] as usize;
    if !len.is_multiple_of(2) || 1 + len > ext_data.len() {
        return Err(TlsParseError::Malformed);
    }
    Ok(ext_data[1..1 + len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect())
}

/// Builds an RFC 10024 TLS 1.3 `ClientHello` record offering the requested named groups and key shares.
pub fn build_tls13_client_hello_record(
    sni: &str,
    groups: &[u16],
    key_shares: &[(u16, usize)],
    include_ech_grease: bool,
) -> Vec<u8> {
    let mut extensions = Vec::new();

    // 0x0000 server_name
    if !sni.is_empty() {
        let sni_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + sni_bytes.len();
        extensions.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        extensions.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        extensions.extend_from_slice(&(entry_len as u16).to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        extensions.extend_from_slice(sni_bytes);
    }

    // 0x000a supported_groups
    extensions.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
    extensions.extend_from_slice(&((2 + groups.len() * 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        extensions.extend_from_slice(&g.to_be_bytes());
    }

    // 0x000d signature_algorithms (needed by strict servers like BoringSSL/OpenSSL)
    let sig_algs: [u16; 4] = [0x0403, 0x0804, 0x0503, 0x0807];
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&((2 + sig_algs.len() * 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        extensions.extend_from_slice(&s.to_be_bytes());
    }

    // 0x002b supported_versions (TLS 1.3 only: 0x0304)
    extensions.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2u8);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    // 0x002d psk_key_exchange_modes (psk_dhe_ke = 1)
    extensions.extend_from_slice(&0x002du16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.push(1u8);
    extensions.push(1u8);

    // 0x0010 ALPN (h2, http/1.1)
    let alpn_protos = b"\x02h2\x08http/1.1";
    extensions.extend_from_slice(&0x0010u16.to_be_bytes());
    extensions.extend_from_slice(&((2 + alpn_protos.len()) as u16).to_be_bytes());
    extensions.extend_from_slice(&(alpn_protos.len() as u16).to_be_bytes());
    extensions.extend_from_slice(alpn_protos);

    // 0x0033 key_share (KeyShareClientHello has 2-byte vector length prefix)
    let mut ks_entries = Vec::new();
    for &(group, klen) in key_shares {
        ks_entries.extend_from_slice(&group.to_be_bytes());
        ks_entries.extend_from_slice(&(klen as u16).to_be_bytes());
        if group == 0x001d && klen == 32 {
            // X25519 basepoint u=9
            let mut x = [0u8; 32];
            x[0] = 9;
            ks_entries.extend_from_slice(&x);
        } else if group == 0x11ec && klen == 1216 {
            // 1184B ML-KEM-768 ek (0x42 bytes -> every 12-bit coeff < 3329) || 32B X25519 basepoint
            ks_entries.extend(std::iter::repeat_n(0x42u8, 1184));
            let mut x = [0u8; 32];
            x[0] = 9;
            ks_entries.extend_from_slice(&x);
        } else {
            ks_entries.extend(std::iter::repeat_n(0x42u8, klen));
        }
    }
    extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    extensions.extend_from_slice(&((2 + ks_entries.len()) as u16).to_be_bytes());
    extensions.extend_from_slice(&(ks_entries.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&ks_entries);

    if include_ech_grease {
        extensions.extend_from_slice(&EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
        extensions.extend_from_slice(&4u16.to_be_bytes());
        extensions.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    }

    // Standard RFC 7685 TLS padding extension (0x0015) when X25519MLKEM768 is offered
    // so synthetic ClientHello fixtures realistically cross the 1,460B single-MSS boundary (~1,580B).
    if key_shares.iter().any(|(g, _)| *g == 0x11ec || *g == 0x11eb) {
        extensions.extend_from_slice(&0x0015u16.to_be_bytes());
        extensions.extend_from_slice(&160u16.to_be_bytes());
        extensions.extend(std::iter::repeat_n(0x00u8, 160));
    }

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(32u8); // legacy_session_id len (middlebox compat)
    body.extend_from_slice(&[0x22u8; 32]);
    let ciphers: [u16; 3] = [0x1301, 0x1302, 0x1303]; // TLS_AES_128_GCM_SHA256, 256, CHACHA20
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.push(1u8); // compression methods len
    body.push(0u8); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut record = Vec::with_capacity(9 + body.len());
    record.push(0x16); // Handshake
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    let blen = body.len();
    record.push(((blen >> 16) & 0xff) as u8);
    record.push(((blen >> 8) & 0xff) as u8);
    record.push((blen & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

/// Builds a synthetic TLS 1.3 `ServerHello` or `HelloRetryRequest` record for fixtures & tests.
pub fn build_tls13_server_hello_record(
    selected_group: u16,
    key_exchange_len: usize,
    is_hrr: bool,
) -> Vec<u8> {
    let mut extensions = Vec::new();
    // 0x002b supported_versions (0x0304)
    extensions.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    // 0x0033 key_share
    extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    if is_hrr {
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&selected_group.to_be_bytes());
    } else {
        // KeyShareServerHello: single entry, NO outer 2-byte length prefix
        extensions.extend_from_slice(&((4 + key_exchange_len) as u16).to_be_bytes());
        extensions.extend_from_slice(&selected_group.to_be_bytes());
        extensions.extend_from_slice(&(key_exchange_len as u16).to_be_bytes());
        extensions.extend(std::iter::repeat_n(0x55u8, key_exchange_len));
    }

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    if is_hrr {
        body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
    } else {
        body.extend_from_slice(&[0x33u8; 32]);
    }
    body.push(32u8);
    body.extend_from_slice(&[0x22u8; 32]);
    body.extend_from_slice(&0x1302u16.to_be_bytes()); // TLS_AES_256_GCM_SHA384
    body.push(0u8); // compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut record = Vec::with_capacity(9 + body.len());
    record.push(0x16);
    record.extend_from_slice(&0x0303u16.to_be_bytes());
    record.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    record.push(0x02);
    let blen = body.len();
    record.push(((blen >> 16) & 0xff) as u8);
    record.push(((blen >> 8) & 0xff) as u8);
    record.push((blen & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_oversized_x25519mlkem768_client_hello_and_ech() {
        let rec = build_tls13_client_hello_record(
            "cloudflare-ech.com",
            &[0x11ec, 0x001d, 0x0017],
            &[(0x11ec, 1216), (0x001d, 32)],
            true,
        );
        assert!(rec.len() > STANDARD_TCP_MSS);

        let outcome = parse_tls_records_from_stream(&rec);
        assert_eq!(outcome.consumed, rec.len());
        match &outcome.messages[0] {
            ParsedHandshake::ClientHello(ch) => {
                assert_eq!(ch.sni.as_deref(), Some("cloudflare-ech.com"));
                assert!(ch.ech_detected);
                assert!(ch.outer_sni_only);
                assert!(ch.exceeds_single_mss);
                assert_eq!(ch.key_shares.len(), 2);
                assert_eq!(ch.key_shares[0].group_id, 0x11ec);
                assert_eq!(ch.key_shares[0].key_exchange_len, 1216);
            }
            other => panic!("expected ClientHello, got {other:?}"),
        }
    }

    #[test]
    fn parses_asymmetric_server_hello_and_hrr_key_share() {
        let sh_rec = build_tls13_server_hello_record(0x11ec, 1120, false);
        let out = parse_tls_records_from_stream(&sh_rec);
        match &out.messages[0] {
            ParsedHandshake::ServerHello(sh) => {
                assert!(!sh.is_hello_retry_request);
                assert_eq!(sh.negotiated_version, 0x0304);
                assert_eq!(sh.selected_group, Some(0x11ec));
                assert_eq!(sh.key_exchange_len, Some(1120));
                assert_eq!(sh.posture, Some(PqcPosture::HybridPostQuantum));
            }
            other => panic!("expected ServerHello, got {other:?}"),
        }

        let hrr_rec = build_tls13_server_hello_record(0x11ec, 0, true);
        let hrr_out = parse_tls_records_from_stream(&hrr_rec);
        match &hrr_out.messages[0] {
            ParsedHandshake::ServerHello(sh) => {
                assert!(sh.is_hello_retry_request);
                assert_eq!(sh.selected_group, Some(0x11ec));
                assert_eq!(sh.key_exchange_len, Some(0));
            }
            other => panic!("expected HRR ServerHello, got {other:?}"),
        }
    }

    #[test]
    fn extracts_tls12_server_key_exchange_named_curve() {
        // Handshake msg_type = 0x0c (ServerKeyExchange), len = 4, curve_type = 0x03 (named_curve), curve = 0x0017 (secp256r1), pubkey_len = 0
        let msg = [0x0c, 0x00, 0x00, 0x04, 0x03, 0x00, 0x17, 0x00];
        assert_eq!(parse_server_key_exchange_ec_curve(&msg), Some(0x0017));

        let non_named = [0x0c, 0x00, 0x00, 0x04, 0x01, 0x00, 0x17, 0x00];
        assert_eq!(parse_server_key_exchange_ec_curve(&non_named), None);
    }
}
