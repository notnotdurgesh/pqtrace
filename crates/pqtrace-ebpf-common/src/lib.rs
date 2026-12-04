#![no_std]

/// Maximum TLS handshake payload chunk copied per eBPF ringbuf event.
pub const MAX_TLS_CHUNK: usize = 1920;
/// Maximum HTTP header slice copied by SSL_write uprobe (never captures payload/body).
pub const MAX_SSL_HEADER_CHUNK: usize = 512;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowTuple {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_version: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireTlsChunkEvent {
    pub cgroup_id: u64,
    pub pid_tgid: u64,
    pub flow: FlowTuple,
    pub tcp_seq: u32,
    pub tcp_flags: u8,
    pub _pad: [u8; 3],
    pub payload_len: u32,
    pub payload: [u8; MAX_TLS_CHUNK],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SslHeaderChunkEvent {
    pub cgroup_id: u64,
    pub pid_tgid: u64,
    pub header_len: u32,
    pub _pad: u32,
    pub header_bytes: [u8; MAX_SSL_HEADER_CHUNK],
}
