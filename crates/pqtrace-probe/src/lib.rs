use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqtrace_core::pqc::{classify_named_group, named_group_name, PqcPosture};
use pqtrace_core::tls::{
    build_tls13_client_hello_record, parse_tls_records_from_stream, ParsedHandshake,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Mutex;

/// Default 24-hour cache TTL for remote SNI PQC capability results.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("refusing to probe private/loopback address {0} without --probe-private")]
    PrivateAddressBlocked(IpAddr),
    #[error("DNS lookup failed for {host}: {msg}")]
    DnsLookupFailed { host: String, msg: String },
    #[error("TCP connection failed: {0}")]
    ConnectFailed(#[from] std::io::Error),
    #[error("probe timed out waiting for ServerHello")]
    Timeout,
    #[error("server did not return a valid TLS 1.3 ServerHello")]
    NoServerHello,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub host: String,
    pub port: u16,
    pub resolved_ip: Option<String>,
    pub supports_pqc: bool,
    pub negotiated_group_id: Option<u16>,
    pub negotiated_group_name: Option<String>,
    pub negotiated_version: Option<u16>,
    pub posture: Option<PqcPosture>,
    pub hello_retry_requested: bool,
    pub client_hello_bytes: usize,
    pub server_hello_bytes: usize,
    pub exceeds_single_mss: bool,
    pub cached: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub timeout: Duration,
    pub cache_ttl: Duration,
    pub allow_private_ips: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            cache_ttl: DEFAULT_CACHE_TTL,
            allow_private_ips: false,
        }
    }
}

struct CachedEntry {
    expires_at: Instant,
    result: ProbeResult,
}

/// Zero-C-dependency pure-Rust RFC 10024 wire prober with 24-hour SNI caching and SSRF guardrails.
#[derive(Clone)]
pub struct PqcWireProber {
    config: ProbeConfig,
    cache: Arc<Mutex<HashMap<(String, u16), CachedEntry>>>,
}

impl Default for PqcWireProber {
    fn default() -> Self {
        Self::new(ProbeConfig::default())
    }
}

impl PqcWireProber {
    pub fn new(config: ProbeConfig) -> Self {
        Self {
            config,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Probes `(host, port)` by sending a pure-Rust RFC 10024 TLS 1.3 `ClientHello` offering
    /// `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`), `X25519` (`0x001D`), and `secp256r1` (`0x0017`),
    /// then parsing the server's `ServerHello` / `HelloRetryRequest`.
    pub async fn probe(&self, host: &str, port: u16) -> Result<ProbeResult, ProbeError> {
        let key = (host.to_ascii_lowercase(), port);
        {
            let guard = self.cache.lock().await;
            if let Some(entry) = guard.get(&key) {
                if Instant::now() < entry.expires_at {
                    let mut hit = entry.result.clone();
                    hit.cached = true;
                    return Ok(hit);
                }
            }
        }

        let addrs: Vec<SocketAddr> = lookup_host((host, port))
            .await
            .map_err(|e| ProbeError::DnsLookupFailed {
                host: host.to_string(),
                msg: e.to_string(),
            })?
            .collect();

        let target = addrs
            .into_iter()
            .next()
            .ok_or_else(|| ProbeError::DnsLookupFailed {
                host: host.to_string(),
                msg: "no IP addresses returned".to_string(),
            })?;

        if !self.config.allow_private_ips && is_restricted_ip(target.ip()) {
            return Err(ProbeError::PrivateAddressBlocked(target.ip()));
        }

        let res = self.probe_socket_addr(host, target).await?;

        let mut guard = self.cache.lock().await;
        guard.insert(
            key,
            CachedEntry {
                expires_at: Instant::now() + self.config.cache_ttl,
                result: res.clone(),
            },
        );
        Ok(res)
    }

    /// Connects directly to `addr` using SNI `host` (useful for testing against local mock servers).
    pub async fn probe_socket_addr(
        &self,
        host: &str,
        addr: SocketAddr,
    ) -> Result<ProbeResult, ProbeError> {
        if !self.config.allow_private_ips && is_restricted_ip(addr.ip()) {
            return Err(ProbeError::PrivateAddressBlocked(addr.ip()));
        }

        let fut = async {
            let mut stream = TcpStream::connect(addr).await?;
            // Offer X25519MLKEM768 (0x11EC) + X25519 (0x001D) key shares, plus SecP256r1MLKEM768 & secp256r1
            let ch = build_tls13_client_hello_record(
                host,
                &[0x11ec, 0x11eb, 0x001d, 0x0017, 0x0018],
                &[(0x11ec, 1216), (0x001d, 32)],
                false,
            );
            let ch_len = ch.len();
            stream.write_all(&ch).await?;
            stream.flush().await?;

            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 2048];
            let mut hrr_seen = false;

            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let parsed = parse_tls_records_from_stream(&buf);
                for msg in parsed.messages {
                    if let ParsedHandshake::ServerHello(sh) = msg {
                        if sh.is_hello_retry_request {
                            hrr_seen = true;
                            // If server sent HRR asking for a group (e.g. X25519 or X25519MLKEM768),
                            // record what group it selected or resend second ClientHello if requested.
                            if let Some(req_group) = sh.selected_group {
                                let klen = match req_group {
                                    0x11ec => 1216,
                                    0x11eb => 1249,
                                    0x001d => 32,
                                    0x0017 => 65,
                                    _ => 32,
                                };
                                let ch2 = build_tls13_client_hello_record(
                                    host,
                                    &[0x11ec, 0x11eb, 0x001d, 0x0017],
                                    &[(req_group, klen)],
                                    false,
                                );
                                buf.clear();
                                stream.write_all(&ch2).await?;
                                stream.flush().await?;
                                break;
                            }
                        } else {
                            let posture = sh.selected_group.map(classify_named_group);
                            let supports_pqc = matches!(
                                posture,
                                Some(PqcPosture::HybridPostQuantum | PqcPosture::PurePostQuantum)
                            );
                            return Ok(ProbeResult {
                                host: host.to_string(),
                                port: addr.port(),
                                resolved_ip: Some(addr.ip().to_string()),
                                supports_pqc,
                                negotiated_group_id: sh.selected_group,
                                negotiated_group_name: sh
                                    .selected_group
                                    .map(|g| named_group_name(g).to_string()),
                                negotiated_version: Some(sh.negotiated_version),
                                posture,
                                hello_retry_requested: hrr_seen,
                                client_hello_bytes: ch_len,
                                server_hello_bytes: sh.record_bytes,
                                exceeds_single_mss: ch_len > pqtrace_core::pqc::STANDARD_TCP_MSS
                                    || sh.exceeds_single_mss,
                                cached: false,
                                error: None,
                            });
                        }
                    }
                }
                if buf.len() > 16384 {
                    break;
                }
            }

            Err(ProbeError::NoServerHello)
        };

        tokio::time::timeout(self.config.timeout, fut)
            .await
            .map_err(|_| ProbeError::Timeout)?
    }
}

fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || v6.is_unique_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtrace_core::tls::build_tls13_server_hello_record;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn probes_mock_rfc10024_server_and_caches_result() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 4096];
            let n = sock.read(&mut req).await.unwrap();
            let parsed = parse_tls_records_from_stream(&req[..n]);
            assert!(!parsed.messages.is_empty());

            let sh = build_tls13_server_hello_record(0x11ec, 1120, false);
            sock.write_all(&sh).await.unwrap();
        });

        // Private IP blocked by default
        let default_prober = PqcWireProber::default();
        let err = default_prober
            .probe_socket_addr("mock.pqc.local", addr)
            .await
            .unwrap_err();
        assert!(matches!(err, ProbeError::PrivateAddressBlocked(_)));

        // Allowed when allow_private_ips = true
        let prober = PqcWireProber::new(ProbeConfig {
            allow_private_ips: true,
            ..Default::default()
        });
        let res = prober
            .probe_socket_addr("mock.pqc.local", addr)
            .await
            .unwrap();
        assert!(res.supports_pqc);
        assert_eq!(res.negotiated_group_id, Some(0x11ec));
        assert_eq!(res.negotiated_group_name.as_deref(), Some("X25519MLKEM768"));
        assert!(res.exceeds_single_mss);
    }

    #[tokio::test]
    async fn handles_hello_retry_request_switching_from_0x11ec_to_0x11eb() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req1 = [0u8; 4096];
            let _ = sock.read(&mut req1).await.unwrap();

            // Server sends HRR requesting SecP256r1MLKEM768 (0x11EB)
            let hrr = build_tls13_server_hello_record(0x11eb, 0, true);
            sock.write_all(&hrr).await.unwrap();

            let mut req2 = [0u8; 4096];
            let n2 = sock.read(&mut req2).await.unwrap();
            let parsed2 = parse_tls_records_from_stream(&req2[..n2]);
            assert!(!parsed2.messages.is_empty());

            // Final ServerHello selects 0x11EB
            let sh = build_tls13_server_hello_record(0x11eb, 1153, false);
            sock.write_all(&sh).await.unwrap();
        });

        let prober = PqcWireProber::new(ProbeConfig {
            allow_private_ips: true,
            ..Default::default()
        });
        let res = prober
            .probe_socket_addr("hrr.pqc.local", addr)
            .await
            .unwrap();
        assert!(res.hello_retry_requested);
        assert!(res.supports_pqc);
        assert_eq!(res.negotiated_group_id, Some(0x11eb));
        assert_eq!(
            res.negotiated_group_name.as_deref(),
            Some("SecP256r1MLKEM768")
        );
    }
}
