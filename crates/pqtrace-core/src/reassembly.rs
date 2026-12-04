use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// Maximum reassembled TLS handshake bytes tracked per unidirectional TCP flow (16 KiB).
pub const MAX_FLOW_BYTES: usize = 16 * 1024;
/// Maximum simultaneous flows tracked before evicting the oldest flow.
pub const DEFAULT_MAX_FLOWS: usize = 4096;

/// Unidirectional TCP 4-tuple identifying one side of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowKey {
    /// Returns the reverse direction flow key (server -> client).
    pub fn reverse(self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

/// Minimal TCP segment view fed into `TcpHandshakeReassembler`.
#[derive(Debug, Clone, Copy)]
pub struct TcpSegment<'a> {
    pub flow: FlowKey,
    pub seq: u32,
    /// Raw TCP flags byte (SYN = 0x02, FIN = 0x01, RST = 0x04, ACK = 0x10).
    pub flags: u8,
    pub payload: &'a [u8],
}

#[derive(Debug)]
struct FlowBuffer {
    base_seq: Option<u32>,
    data: Vec<u8>,
    present: Vec<bool>,
    contiguous_len: usize,
    consumed: usize,
    total_written: usize,
}

impl FlowBuffer {
    fn new() -> Self {
        Self {
            base_seq: None,
            data: vec![0u8; MAX_FLOW_BYTES],
            present: vec![false; MAX_FLOW_BYTES],
            contiguous_len: 0,
            consumed: 0,
            total_written: 0,
        }
    }

    fn ingest(&mut self, seq: u32, is_syn: bool, payload: &[u8]) {
        // TCP SYN consumes 1 sequence number (ISN); any TFO payload on SYN starts at ISN + 1.
        let data_seq = if is_syn {
            let isn_plus_one = seq.wrapping_add(1);
            if self.base_seq.is_none() {
                self.base_seq = Some(isn_plus_one);
            }
            isn_plus_one
        } else {
            if self.base_seq.is_none() {
                // Mid-stream fallback when SYN wasn't captured.
                if payload.is_empty() {
                    return;
                }
                self.base_seq = Some(seq);
            }
            seq
        };

        if payload.is_empty() {
            return;
        }

        let base = self.base_seq.expect("base_seq initialized above");
        let rel = data_seq.wrapping_sub(base) as usize;
        if rel >= MAX_FLOW_BYTES {
            // Either beyond 16 KiB handshake cap or stale pre-ISN wraparound packet.
            return;
        }

        let max_copy = (MAX_FLOW_BYTES - rel).min(payload.len());
        for (i, &byte) in payload[..max_copy].iter().enumerate() {
            let idx = rel + i;
            // Ignore duplicate retransmissions cleanly without overwriting verified bytes.
            if !self.present[idx] {
                self.data[idx] = byte;
                self.present[idx] = true;
                self.total_written += 1;
            }
        }

        while self.contiguous_len < MAX_FLOW_BYTES && self.present[self.contiguous_len] {
            self.contiguous_len += 1;
        }
    }

    fn unconsumed_contiguous(&self) -> &[u8] {
        if self.consumed >= self.contiguous_len {
            &[]
        } else {
            &self.data[self.consumed..self.contiguous_len]
        }
    }

    fn advance(&mut self, n: usize) {
        self.consumed = (self.consumed + n).min(self.contiguous_len);
    }
}

/// Sequence-aware, bounded per-flow TCP stream reassembler.
///
/// Tracks `ISN + 1` (supporting TCP Fast Open payloads carried on `SYN`),
/// out-of-order segments, and duplicate retransmissions up to `16 KiB` per flow.
pub struct TcpHandshakeReassembler {
    flows: HashMap<FlowKey, FlowBuffer>,
    order: VecDeque<FlowKey>,
    max_flows: usize,
}

impl Default for TcpHandshakeReassembler {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FLOWS)
    }
}

impl TcpHandshakeReassembler {
    pub fn new(max_flows: usize) -> Self {
        Self {
            flows: HashMap::new(),
            order: VecDeque::new(),
            max_flows: max_flows.max(1),
        }
    }

    /// Ingest one TCP segment and return the currently available unconsumed contiguous bytes for its flow.
    pub fn push_segment(&mut self, seg: TcpSegment<'_>) -> &[u8] {
        let is_syn = (seg.flags & 0x02) != 0;

        if !self.flows.contains_key(&seg.flow) {
            while self.flows.len() >= self.max_flows {
                if let Some(oldest) = self.order.pop_front() {
                    self.flows.remove(&oldest);
                } else {
                    break;
                }
            }
            self.flows.insert(seg.flow, FlowBuffer::new());
            self.order.push_back(seg.flow);
        }

        let buf = self.flows.get_mut(&seg.flow).expect("flow inserted");
        buf.ingest(seg.seq, is_syn, seg.payload);
        buf.unconsumed_contiguous()
    }

    /// Mark `n` bytes as consumed from `flow` after a TLS record or HTTP frame has been parsed.
    pub fn consume(&mut self, flow: &FlowKey, n: usize) {
        if let Some(buf) = self.flows.get_mut(flow) {
            buf.advance(n);
        }
    }

    /// Returns total unique payload bytes written for a flow.
    pub fn flow_bytes_received(&self, flow: &FlowKey) -> usize {
        self.flows.get(flow).map(|b| b.total_written).unwrap_or(0)
    }

    /// Returns contiguous unconsumed bytes currently available for `flow`.
    pub fn contiguous_bytes(&self, flow: &FlowKey) -> &[u8] {
        self.flows
            .get(flow)
            .map(FlowBuffer::unconsumed_contiguous)
            .unwrap_or(&[])
    }

    /// Remove a finished flow (e.g. on FIN/RST).
    pub fn remove_flow(&mut self, flow: &FlowKey) {
        self.flows.remove(flow);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_flow() -> FlowKey {
        FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 54321,
            dst_ip: IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)),
            dst_port: 443,
        }
    }

    #[test]
    fn reassembles_out_of_order_and_duplicate_segments() {
        let mut r = TcpHandshakeReassembler::default();
        let flow = sample_flow();

        // SYN with ISN = u32::MAX - 10 to also verify wrapping sequence arithmetic!
        let isn = u32::MAX - 10;
        assert_eq!(
            r.push_segment(TcpSegment {
                flow,
                seq: isn,
                flags: 0x02,
                payload: &[],
            }),
            b""
        );

        let seg1_seq = isn.wrapping_add(1);
        let seg2_seq = seg1_seq.wrapping_add(5);

        // Segment 2 arrives BEFORE Segment 1
        assert_eq!(
            r.push_segment(TcpSegment {
                flow,
                seq: seg2_seq,
                flags: 0x10,
                payload: b"WORLD",
            }),
            b""
        );

        // Duplicate retransmission of Segment 2
        assert_eq!(
            r.push_segment(TcpSegment {
                flow,
                seq: seg2_seq,
                flags: 0x10,
                payload: b"WORLD",
            }),
            b""
        );

        // Segment 1 arrives and unlocks full contiguous stream
        let stream = r.push_segment(TcpSegment {
            flow,
            seq: seg1_seq,
            flags: 0x10,
            payload: b"HELLO",
        });
        assert_eq!(stream, b"HELLOWORLD");
    }

    #[test]
    fn handles_tcp_fast_open_payload_on_syn() {
        let mut r = TcpHandshakeReassembler::default();
        let flow = sample_flow();
        let isn = 5000u32;

        // TFO SYN carries first 6 bytes of ClientHello; seq=5000, data occupies [5001..5007)
        let s1 = r.push_segment(TcpSegment {
            flow,
            seq: isn,
            flags: 0x02,
            payload: b"\x16\x03\x01\x06\xdc\x01",
        });
        assert_eq!(s1, b"\x16\x03\x01\x06\xdc\x01");

        // Next segment starts at ISN + 1 + 6 = 5007
        let s2 = r.push_segment(TcpSegment {
            flow,
            seq: 5007,
            flags: 0x10,
            payload: b"\x00\x06\xd8",
        });
        assert_eq!(s2, b"\x16\x03\x01\x06\xdc\x01\x00\x06\xd8");
    }
}
