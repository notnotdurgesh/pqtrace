use pqtrace_core::http_auth::AuthFinding;
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_server::TelemetryBatch;

/// Sends telemetry findings to `pqtrace-server` (`POST /v1/telemetry`) using HTTP(S) via `reqwest`,
/// optionally attaching a Bearer API key (`Authorization: Bearer <key>`).
pub async fn post_telemetry(
    endpoint: &str,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    api_key: Option<&str>,
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) -> Result<(), String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(format!(
            "unsupported endpoint scheme (expected http:// or https://): {endpoint}"
        ));
    }

    let url = format!("{trimmed}/v1/telemetry");
    let batch = TelemetryBatch {
        cluster: cluster.to_string(),
        namespace: namespace.map(str::to_string),
        node_name: node_name.to_string(),
        tls_sessions: tls_sessions.to_vec(),
        auth_findings: auth_findings.to_vec(),
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;

    let mut req = client.post(&url).json(&batch);
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        req = req.bearer_auth(key);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("failed to connect to pqtrace-server at {url}: {e}"))?;

    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("pqtrace-server returned HTTP {}", resp.status()))
    }
}
