use pqtrace_core::http_auth::AuthFinding;
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_server::TelemetryBatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Sends telemetry findings to `pqtrace-server` (`POST /v1/telemetry`) using pure-Rust HTTP/1.1 over Tokio.
pub async fn post_telemetry(
    endpoint: &str,
    cluster: &str,
    node_name: &str,
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) -> Result<(), String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported endpoint scheme (expected http://...): {endpoint}"))?;

    let (host_port, base_path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };

    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };

    let batch = TelemetryBatch {
        cluster: cluster.to_string(),
        node_name: node_name.to_string(),
        tls_sessions: tls_sessions.to_vec(),
        auth_findings: auth_findings.to_vec(),
    };
    let body = serde_json::to_vec(&batch).map_err(|e| e.to_string())?;

    let path = format!("{base_path}/v1/telemetry");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("failed to connect to pqtrace-server at {addr}: {e}"))?;
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp).await;
    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();

    if status_line.contains(" 200 ") || status_line.contains(" 201 ") {
        Ok(())
    } else {
        Err(format!(
            "pqtrace-server returned unexpected status: {status_line}"
        ))
    }
}
