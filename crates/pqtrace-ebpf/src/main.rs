#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    helpers::{bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_probe_read_user_buf},
    macros::{classifier, map, uprobe},
    maps::{PerCpuArray, RingBuf},
    programs::{ProbeContext, TcContext},
};
use pqtrace_ebpf_common::{
    FlowTuple, MAX_SSL_HEADER_CHUNK, MAX_TLS_CHUNK, SslHeaderChunkEvent, WireTlsChunkEvent,
};

/// Per-CPU scratch buffer for nonlinear sk_buff reads via `ctx.load_bytes()` (`bpf_skb_load_bytes`).
/// Avoids eBPF 512-byte stack limits and prevents dropping GRO/TSO paged PQC ClientHello segments.
#[map]
static SCRATCH_SKB: PerCpuArray<[u8; 2048]> = PerCpuArray::with_max_entries(1, 0);

#[map]
static SCRATCH_EVENT: PerCpuArray<WireTlsChunkEvent> = PerCpuArray::with_max_entries(1, 0);

#[map]
static SCRATCH_SSL: PerCpuArray<SslHeaderChunkEvent> = PerCpuArray::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// TC egress/ingress classifier capturing TCP TLS handshake segments safely across nonlinear sk_buffs.
#[classifier]
pub fn pqtrace_tc_tls(ctx: TcContext) -> i32 {
    match try_tc_tls(&ctx) {
        Ok(act) => act,
        Err(_) => TC_ACT_OK,
    }
}

fn try_tc_tls(ctx: &TcContext) -> Result<i32, ()> {
    let pkt_len = ctx.len() as usize;
    if pkt_len < 54 {
        return Ok(TC_ACT_OK);
    }

    let buf = SCRATCH_SKB.get_ptr_mut(0).ok_or(())?;
    // SAFETY: Per-CPU array slot is exclusive to the running eBPF invocation.
    let buf = unsafe { &mut *buf };

    let copy_len = pkt_len.min(2048);
    // Mandatory nonlinear sk_buff safety: always use bpf_skb_load_bytes via ctx.load_bytes()
    // rather than raw data/data_end pointer arithmetic.
    ctx.load_bytes(0, &mut buf[..copy_len]).map_err(|_| ())?;

    if copy_len < 14 {
        return Ok(TC_ACT_OK);
    }
    let ethertype = u16::from_be_bytes([buf[12], buf[13]]);
    if ethertype != 0x0800 {
        // IPv4 fast path (extend with 0x86dd IPv6 offset in next iteration)
        return Ok(TC_ACT_OK);
    }
    if copy_len < 34 {
        return Ok(TC_ACT_OK);
    }
    let ihl = ((buf[14] & 0x0f) as usize) * 4;
    if ihl < 20 || 14 + ihl + 20 > copy_len {
        return Ok(TC_ACT_OK);
    }
    let ip_proto = buf[14 + 9];
    if ip_proto != 6 {
        return Ok(TC_ACT_OK);
    }

    let tcp_off = 14 + ihl;
    let src_port = u16::from_be_bytes([buf[tcp_off], buf[tcp_off + 1]]);
    let dst_port = u16::from_be_bytes([buf[tcp_off + 2], buf[tcp_off + 3]]);
    let tcp_seq = u32::from_be_bytes([
        buf[tcp_off + 4],
        buf[tcp_off + 5],
        buf[tcp_off + 6],
        buf[tcp_off + 7],
    ]);
    let data_off = ((buf[tcp_off + 12] >> 4) as usize) * 4;
    let tcp_flags = buf[tcp_off + 13];
    let payload_off = tcp_off + data_off;
    if data_off < 20 || payload_off > copy_len {
        return Ok(TC_ACT_OK);
    }

    let payload_len = copy_len - payload_off;
    let is_syn = (tcp_flags & 0x02) != 0;
    let looks_like_tls_handshake = payload_len >= 5 && buf[payload_off] == 0x16;
    if !is_syn && !looks_like_tls_handshake && payload_len == 0 {
        return Ok(TC_ACT_OK);
    }

    let ev_ptr = SCRATCH_EVENT.get_ptr_mut(0).ok_or(())?;
    let ev = unsafe { &mut *ev_ptr };
    ev.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    ev.pid_tgid = bpf_get_current_pid_tgid();
    ev.flow = FlowTuple {
        src_ip: [
            buf[26], buf[27], buf[28], buf[29], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        dst_ip: [
            buf[30], buf[31], buf[32], buf[33], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        src_port,
        dst_port,
        ip_version: 4,
        _pad: [0; 3],
    };
    ev.tcp_seq = tcp_seq;
    ev.tcp_flags = tcp_flags;

    let chunk = payload_len.min(MAX_TLS_CHUNK);
    ev.payload_len = chunk as u32;
    if chunk > 0 {
        ev.payload[..chunk].copy_from_slice(&buf[payload_off..payload_off + chunk]);
    }

    if let Some(mut entry) = EVENTS.reserve::<WireTlsChunkEvent>(0) {
        entry.write(*ev);
        entry.submit(0);
    }

    Ok(TC_ACT_OK)
}

/// Uprobe on OpenSSL / statically-linked Node `SSL_write(SSL *ssl, const void *buf, int num)`.
/// Captures ONLY up to 512 bytes of plaintext HTTP headers; body/tokens are stripped in userspace.
#[uprobe]
pub fn pqtrace_uprobe_ssl_write(ctx: ProbeContext) -> u32 {
    let _ = try_uprobe_ssl_write(&ctx);
    0
}

fn try_uprobe_ssl_write(ctx: &ProbeContext) -> Result<(), ()> {
    let buf_ptr: *const u8 = ctx.arg(1).ok_or(())?;
    let num: i32 = ctx.arg(2).ok_or(())?;
    if num <= 0 {
        return Ok(());
    }

    let ev_ptr = SCRATCH_SSL.get_ptr_mut(0).ok_or(())?;
    let ev = unsafe { &mut *ev_ptr };
    ev.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    ev.pid_tgid = bpf_get_current_pid_tgid();

    let read_len = (num as usize).min(MAX_SSL_HEADER_CHUNK);
    ev.header_len = read_len as u32;
    unsafe {
        bpf_probe_read_user_buf(buf_ptr, &mut ev.header_bytes[..read_len]).map_err(|_| ())?;
    }

    if let Some(mut entry) = EVENTS.reserve::<SslHeaderChunkEvent>(0) {
        entry.write(*ev);
        entry.submit(0);
    }
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
