use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::http_auth::{inspect_http_payload, AuthFinding};
use crate::pqc::{
    classify_named_group, compute_verdict, named_group_name, DowngradeVerdict, PqcPosture,
};
use crate::reassembly::{FlowKey, TcpHandshakeReassembler, TcpSegment};
use crate::tls::{
    parse_tls_records_from_stream, ClientHelloInfo, ParsedHandshake, ServerHelloInfo,
};

#[derive(Debug, Error)]
pub enum PcapError {
    #[error("unrecognized pcap or pcapng magic header")]
    InvalidMagic,
    #[error("truncated pcap file")]
    Truncated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSessionObservation {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub sni: String,
    pub ech_detected: bool,
    pub outer_sni_only: bool,
    pub client_offered_groups: Vec<String>,
    pub negotiated_group_id: u16,
    pub negotiated_group_name: String,
    pub negotiated_version: u16,
    pub posture: PqcPosture,
    pub client_hello_bytes: usize,
    pub server_hello_bytes: usize,
    pub exceeds_single_mss: bool,
    pub remote_supports_pqc: Option<bool>,
    pub verdict: DowngradeVerdict,
    pub container_image: Option<String>,
    pub runtime_lib: Option<String>,
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PcapAnalysisResult {
    pub packets_parsed: usize,
    pub tls_sessions: Vec<TlsSessionObservation>,
    pub auth_findings: Vec<AuthFinding>,
}

#[derive(Default)]
struct PendingFlowState {
    client_hello: Option<ClientHelloInfo>,
    server_hello: Option<ServerHelloInfo>,
    tls12_curve: Option<u16>,
}

/// Analyzes a `.pcap` or `.pcapng` byte buffer in pure Rust, performing sequence-aware
/// TCP reassembly, TLS 1.2/1.3 handshake extraction, and plaintext HTTP/1.1 & HTTP/2 inspection.
pub fn analyze_pcap_bytes(data: &[u8]) -> Result<PcapAnalysisResult, PcapError> {
    if data.len() < 24 {
        return Err(PcapError::Truncated);
    }

    let packets = if data[0..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        read_pcapng_packets(data)?
    } else {
        read_classic_pcap_packets(data)?
    };

    let mut reassembler = TcpHandshakeReassembler::default();
    let mut flow_states: HashMap<FlowKey, PendingFlowState> = HashMap::new();
    let mut auth_findings = Vec::new();
    let packets_parsed = packets.len();

    for (link_type, pkt) in packets {
        let Some((flow, seq, flags, payload)) = extract_tcp_segment(link_type, pkt) else {
            continue;
        };

        // Plaintext HTTP/1.1 or HTTP/2 inspection (for decrypted/uprobe/sidecar non-TLS traces)
        if !payload.is_empty() {
            let mut found = inspect_http_payload(payload);
            auth_findings.append(&mut found);
        }

        let stream = reassembler.push_segment(TcpSegment {
            flow,
            seq,
            flags,
            payload,
        });

        if stream.is_empty() {
            continue;
        }

        let outcome = parse_tls_records_from_stream(stream);
        if outcome.consumed > 0 {
            for msg in outcome.messages {
                match msg {
                    ParsedHandshake::ClientHello(ch) => {
                        let st = flow_states.entry(flow).or_default();
                        st.client_hello = Some(ch);
                    }
                    ParsedHandshake::ServerHello(sh) => {
                        // ServerHello travels on reverse flow (server -> client)
                        let client_flow = flow.reverse();
                        let st = flow_states.entry(client_flow).or_default();
                        if !sh.is_hello_retry_request {
                            st.server_hello = Some(sh);
                        }
                    }
                    ParsedHandshake::ServerKeyExchangeEcCurve { named_curve } => {
                        let client_flow = flow.reverse();
                        let st = flow_states.entry(client_flow).or_default();
                        st.tls12_curve = Some(named_curve);
                    }
                    ParsedHandshake::OtherHandshake { .. } => {}
                }
            }
            reassembler.consume(&flow, outcome.consumed);
        }
    }

    let mut tls_sessions = Vec::new();
    for (flow, st) in flow_states {
        let Some(ch) = st.client_hello else {
            continue;
        };
        let (group_id, neg_ver, sh_bytes) = if let Some(sh) = st.server_hello {
            let g = sh.selected_group.or(st.tls12_curve).unwrap_or(0);
            (g, sh.negotiated_version, sh.record_bytes)
        } else if let Some(curve) = st.tls12_curve {
            (curve, 0x0303, 0)
        } else {
            // ClientHello-only capture: infer strongest offered share
            let g = ch
                .key_shares
                .first()
                .map(|k| k.group_id)
                .or_else(|| ch.supported_groups.first().copied())
                .unwrap_or(0);
            (g, 0, 0)
        };

        let posture = classify_named_group(group_id);
        let verdict = compute_verdict(posture, ch.ech_detected, None);
        let sni = ch.sni.unwrap_or_else(|| flow.dst_ip.to_string());
        let exceeds_single_mss = ch.exceeds_single_mss || sh_bytes > crate::pqc::STANDARD_TCP_MSS;

        tls_sessions.push(TlsSessionObservation {
            src_ip: flow.src_ip.to_string(),
            src_port: flow.src_port,
            dst_ip: flow.dst_ip.to_string(),
            dst_port: flow.dst_port,
            sni,
            ech_detected: ch.ech_detected,
            outer_sni_only: ch.outer_sni_only,
            client_offered_groups: ch
                .supported_groups
                .iter()
                .map(|g| named_group_name(*g).to_string())
                .collect(),
            negotiated_group_id: group_id,
            negotiated_group_name: named_group_name(group_id).to_string(),
            negotiated_version: neg_ver,
            posture,
            client_hello_bytes: ch.record_bytes,
            server_hello_bytes: sh_bytes,
            exceeds_single_mss,
            remote_supports_pqc: None,
            verdict,
            container_image: None,
            runtime_lib: None,
            remediation: None,
            cluster: None,
            namespace: None,
            pod_name: None,
            container_id: None,
        });
    }

    // Deterministic ordering by dst_ip, src_port
    tls_sessions.sort_by(|a, b| a.sni.cmp(&b.sni).then(a.src_port.cmp(&b.src_port)));

    Ok(PcapAnalysisResult {
        packets_parsed,
        tls_sessions,
        auth_findings,
    })
}

fn read_classic_pcap_packets(data: &[u8]) -> Result<Vec<(u32, &[u8])>, PcapError> {
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let le = match magic {
        0xa1b2c3d4 | 0xa1b23c4d => true,
        0xd4c3b2a1 | 0x4d3cb2a1 => false,
        _ => return Err(PcapError::InvalidMagic),
    };

    let read_u32 = |b: &[u8]| -> u32 {
        if le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };

    let link_type = read_u32(&data[20..24]);
    let mut pos = 24usize;
    let mut out = Vec::new();
    while pos + 16 <= data.len() {
        let incl_len = read_u32(&data[pos + 8..pos + 12]) as usize;
        pos += 16;
        if pos + incl_len > data.len() {
            break;
        }
        out.push((link_type, &data[pos..pos + incl_len]));
        pos += incl_len;
    }
    Ok(out)
}

fn read_pcapng_packets(data: &[u8]) -> Result<Vec<(u32, &[u8])>, PcapError> {
    let mut pos = 0usize;
    let mut link_types: Vec<u32> = Vec::new();
    let mut out = Vec::new();

    while pos + 12 <= data.len() {
        let block_type =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let block_len =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                as usize;
        if block_len < 12 || pos + block_len > data.len() {
            break;
        }
        let body = &data[pos + 8..pos + block_len - 4];
        match block_type {
            0x0000_0001 if body.len() >= 2 => {
                // Interface Description Block
                let lt = u16::from_le_bytes([body[0], body[1]]) as u32;
                link_types.push(lt);
            }
            0x0000_0006 if body.len() >= 20 => {
                // Enhanced Packet Block
                let iface_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
                let cap_len = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
                let lt = *link_types.get(iface_id).unwrap_or(&1);
                if 20 + cap_len <= body.len() {
                    out.push((lt, &body[20..20 + cap_len]));
                }
            }
            0x0000_0003 if body.len() >= 4 => {
                // Simple Packet Block
                let lt = *link_types.first().unwrap_or(&1);
                out.push((lt, &body[4..]));
            }
            _ => {}
        }
        pos += block_len;
    }

    Ok(out)
}

fn extract_tcp_segment(link_type: u32, pkt: &[u8]) -> Option<(FlowKey, u32, u8, &[u8])> {
    let (ethertype, l3) = match link_type {
        1 => {
            // Ethernet
            if pkt.len() < 14 {
                return None;
            }
            let mut et = u16::from_be_bytes([pkt[12], pkt[13]]);
            let mut offset = 14usize;
            // Handle 802.1Q VLAN tag
            if et == 0x8100 && pkt.len() >= 18 {
                et = u16::from_be_bytes([pkt[16], pkt[17]]);
                offset = 18;
            }
            (et, &pkt[offset..])
        }
        113 => {
            // Linux cooked capture v1 (SLL)
            if pkt.len() < 16 {
                return None;
            }
            let et = u16::from_be_bytes([pkt[14], pkt[15]]);
            (et, &pkt[16..])
        }
        276 => {
            // Linux cooked capture v2 (SLL2)
            if pkt.len() < 20 {
                return None;
            }
            let et = u16::from_be_bytes([pkt[0], pkt[1]]);
            (et, &pkt[20..])
        }
        101 => {
            // Raw IP
            if pkt.is_empty() {
                return None;
            }
            let ver = pkt[0] >> 4;
            let et = if ver == 6 { 0x86dd } else { 0x0800 };
            (et, pkt)
        }
        _ => return None,
    };

    let (src_ip, dst_ip, proto, l4) = match ethertype {
        0x0800 => {
            if l3.len() < 20 {
                return None;
            }
            let ihl = ((l3[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > l3.len() {
                return None;
            }
            let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
            let end = total_len.min(l3.len());
            if end < ihl {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]));
            (src, dst, l3[9], &l3[ihl..end])
        }
        0x86dd => {
            if l3.len() < 40 {
                return None;
            }
            let plen = u16::from_be_bytes([l3[4], l3[5]]) as usize;
            let end = (40 + plen).min(l3.len());
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&l3[8..24]);
            d.copy_from_slice(&l3[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                l3[6],
                &l3[40..end],
            )
        }
        _ => return None,
    };

    if proto != 6 || l4.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
    let data_offset = ((l4[12] >> 4) as usize) * 4;
    let flags = l4[13];
    if data_offset < 20 || data_offset > l4.len() {
        return None;
    }

    Some((
        FlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        seq,
        flags,
        &l4[data_offset..],
    ))
}

/// Packet tuple `(src_ip, src_port, dst_ip, dst_port, tcp_seq, tcp_flags, payload)` for [`build_synthetic_pcap`].
pub type SyntheticPacket<'a> = (Ipv4Addr, u16, Ipv4Addr, u16, u32, u8, &'a [u8]);

/// Helper to build a classic `.pcap` byte buffer from Ethernet+IPv4+TCP frames (used for tests & demo fixtures).
pub fn build_synthetic_pcap(packets: &[SyntheticPacket<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    // Global header (little-endian microsecond Ethernet)
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET

    for (idx, &(src_ip, src_port, dst_ip, dst_port, seq, flags, payload)) in
        packets.iter().enumerate()
    {
        let mut frame = Vec::with_capacity(14 + 20 + 20 + payload.len());
        // Ethernet header
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());

        // IPv4 header
        let total_len = (20 + 20 + payload.len()) as u16;
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&((idx as u16) + 1).to_be_bytes());
        frame.extend_from_slice(&[0x40, 0x00]); // DF
        frame.push(64);
        frame.push(6); // TCP
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&src_ip.octets());
        frame.extend_from_slice(&dst_ip.octets());

        // TCP header
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes()); // ack
        frame.push(0x50); // data offset = 5 (20 bytes)
        frame.push(flags);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(payload);

        // PCAP packet header
        out.extend_from_slice(&(1700000000u32 + idx as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{build_tls13_client_hello_record, build_tls13_server_hello_record};

    #[test]
    fn analyzes_multi_segment_pqc_client_hello_and_downgrade_in_pcap() {
        let client_ip = Ipv4Addr::new(172, 17, 0, 2);
        let openai_ip = Ipv4Addr::new(104, 18, 7, 192);
        let anthropic_ip = Ipv4Addr::new(160, 79, 104, 10);

        // Flow 1: node:20-slim downgrades to X25519 against api.openai.com
        let ch1 = build_tls13_client_hello_record(
            "api.openai.com",
            &[0x001d, 0x0017],
            &[(0x001d, 32)],
            false,
        );
        let sh1 = build_tls13_server_hello_record(0x001d, 32, false);

        // Flow 2: Multi-segment fragmented X25519MLKEM768 ClientHello (> 1460B) to api.anthropic.com
        let ch2 = build_tls13_client_hello_record(
            "api.anthropic.com",
            &[0x11ec, 0x001d],
            &[(0x11ec, 1216), (0x001d, 32)],
            false,
        );
        assert!(ch2.len() > 1460);
        let (ch2_a, ch2_b) = ch2.split_at(1200);
        let sh2 = build_tls13_server_hello_record(0x11ec, 1120, false);

        let pcap = build_synthetic_pcap(&[
            (client_ip, 40001, openai_ip, 443, 1000, 0x02, &[]),
            (openai_ip, 443, client_ip, 40001, 2000, 0x12, &[]),
            (client_ip, 40001, openai_ip, 443, 1001, 0x18, &ch1),
            (openai_ip, 443, client_ip, 40001, 2001, 0x18, &sh1),
            // Flow 2 arrives out of order: ch2_b before ch2_a!
            (client_ip, 40002, anthropic_ip, 443, 5000, 0x02, &[]),
            (anthropic_ip, 443, client_ip, 40002, 8000, 0x12, &[]),
            (
                client_ip,
                40002,
                anthropic_ip,
                443,
                5001 + 1200,
                0x18,
                ch2_b,
            ),
            (client_ip, 40002, anthropic_ip, 443, 5001, 0x18, ch2_a),
            (anthropic_ip, 443, client_ip, 40002, 8001, 0x18, &sh2),
        ]);

        let result = analyze_pcap_bytes(&pcap).unwrap();
        assert_eq!(result.tls_sessions.len(), 2);

        let anth = result
            .tls_sessions
            .iter()
            .find(|s| s.sni == "api.anthropic.com")
            .unwrap();
        assert_eq!(anth.negotiated_group_id, 0x11ec);
        assert_eq!(anth.posture, PqcPosture::HybridPostQuantum);
        assert!(anth.exceeds_single_mss);

        let oai = result
            .tls_sessions
            .iter()
            .find(|s| s.sni == "api.openai.com")
            .unwrap();
        assert_eq!(oai.negotiated_group_id, 0x001d);
        assert_eq!(oai.posture, PqcPosture::Priority1EccExit);
    }

    #[test]
    fn handles_tls13_hrr_group_switch_and_tls12_server_key_exchange_in_pcap() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 5);
        let hrr_server = Ipv4Addr::new(198, 51, 100, 10);
        let tls12_server = Ipv4Addr::new(198, 51, 100, 20);

        // Flow A: Client offers X25519 (0x001D), server sends HRR asking for SecP256r1MLKEM768 (0x11EB),
        // client retries with 0x11EB, server sends final ServerHello selecting 0x11EB.
        let ch_a1 = build_tls13_client_hello_record(
            "hrr-pqc.example.com",
            &[0x11eb, 0x11ec, 0x001d],
            &[(0x001d, 32)],
            false,
        );
        let hrr_a = build_tls13_server_hello_record(0x11eb, 0, true);
        let ch_a2 = build_tls13_client_hello_record(
            "hrr-pqc.example.com",
            &[0x11eb, 0x11ec, 0x001d],
            &[(0x11eb, 1249)],
            false,
        );
        let sh_a = build_tls13_server_hello_record(0x11eb, 1153, false);

        // Flow B: Legacy TLS 1.2 handshake where ServerHello omits key_share and ServerKeyExchange carries 0x0017 (secp256r1)
        let ch_b = build_tls13_client_hello_record("legacy12.example.com", &[0x0017], &[], false);
        let mut sh_b_body = Vec::new();
        sh_b_body.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2
        sh_b_body.extend_from_slice(&[0x77u8; 32]);
        sh_b_body.push(0); // session id len
        sh_b_body.extend_from_slice(&0xc02fu16.to_be_bytes()); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        sh_b_body.push(0); // compression
        let mut sh_b_rec = vec![0x16, 0x03, 0x03];
        sh_b_rec.extend_from_slice(&((4 + sh_b_body.len()) as u16).to_be_bytes());
        sh_b_rec.push(0x02);
        sh_b_rec.extend_from_slice(&[0x00, 0x00, sh_b_body.len() as u8]);
        sh_b_rec.extend_from_slice(&sh_b_body);

        // TLS 1.2 ServerKeyExchange record: curve_type=0x03, named_curve=0x0017
        let ske_rec = vec![
            0x16, 0x03, 0x03, 0x00, 0x08, // record header (8 bytes)
            0x0c, 0x00, 0x00, 0x04, // ServerKeyExchange len 4
            0x03, 0x00, 0x17, 0x00, // named_curve secp256r1
        ];

        let pcap = build_synthetic_pcap(&[
            (client_ip, 51001, hrr_server, 443, 1000, 0x02, &[]),
            (hrr_server, 443, client_ip, 51001, 2000, 0x02, &[]),
            (client_ip, 51001, hrr_server, 443, 1001, 0x18, &ch_a1),
            (hrr_server, 443, client_ip, 51001, 2001, 0x18, &hrr_a),
            (
                client_ip,
                51001,
                hrr_server,
                443,
                1001 + ch_a1.len() as u32,
                0x18,
                &ch_a2,
            ),
            (
                hrr_server,
                443,
                client_ip,
                51001,
                2001 + hrr_a.len() as u32,
                0x18,
                &sh_a,
            ),
            (client_ip, 51002, tls12_server, 443, 3000, 0x02, &[]),
            (tls12_server, 443, client_ip, 51002, 4000, 0x02, &[]),
            (client_ip, 51002, tls12_server, 443, 3001, 0x18, &ch_b),
            (tls12_server, 443, client_ip, 51002, 4001, 0x18, &sh_b_rec),
            (
                tls12_server,
                443,
                client_ip,
                51002,
                4001 + sh_b_rec.len() as u32,
                0x18,
                &ske_rec,
            ),
        ]);

        let res = analyze_pcap_bytes(&pcap).unwrap();
        let hrr_obs = res
            .tls_sessions
            .iter()
            .find(|s| s.sni == "hrr-pqc.example.com")
            .unwrap();
        assert_eq!(hrr_obs.negotiated_group_id, 0x11eb);
        assert_eq!(hrr_obs.negotiated_group_name, "SecP256r1MLKEM768");
        assert_eq!(hrr_obs.posture, PqcPosture::HybridPostQuantum);

        let t12_obs = res
            .tls_sessions
            .iter()
            .find(|s| s.sni == "legacy12.example.com")
            .unwrap();
        assert_eq!(t12_obs.negotiated_version, 0x0303);
        assert_eq!(t12_obs.negotiated_group_id, 0x0017);
        assert_eq!(t12_obs.negotiated_group_name, "secp256r1");
        assert_eq!(t12_obs.posture, PqcPosture::Priority1EccExit);
    }
}
