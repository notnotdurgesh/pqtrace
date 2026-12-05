pub mod storage;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use pqtrace_cbom::{build_cyclonedx_cbom, cyclonedx::CycloneDxBom};
use pqtrace_core::http_auth::AuthFinding;
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_core::pqc::DowngradeVerdict;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

pub use storage::{
    init_db, open_store, DowngradeTupleSet, PostgresStore, SqliteStore, TelemetryStore,
};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn TelemetryStore>,
    pub api_key: Option<String>,
    pub webhook_url: Option<String>,
    pub http_client: reqwest::Client,
    pub alerted_downgrades: Arc<AsyncMutex<DowngradeTupleSet>>,
}

impl AppState {
    pub fn new(
        store: Arc<dyn TelemetryStore>,
        api_key: Option<String>,
        webhook_url: Option<String>,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        Self {
            store,
            api_key: api_key.filter(|k| !k.trim().is_empty()),
            webhook_url: webhook_url.filter(|u| !u.trim().is_empty()),
            http_client,
            alerted_downgrades: Arc::new(AsyncMutex::new(HashSet::new())),
        }
    }

    pub async fn initialize_with_store(
        store: Arc<dyn TelemetryStore>,
        api_key: Option<String>,
        webhook_url: Option<String>,
    ) -> Result<Self, String> {
        let seen = store.load_seen_downgrade_pairs().await?;
        let state = Self::new(store, api_key, webhook_url);
        *state.alerted_downgrades.lock().await = seen;
        Ok(state)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryBatch {
    pub cluster: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub node_name: String,
    #[serde(default)]
    pub tls_sessions: Vec<TlsSessionObservation>,
    #[serde(default)]
    pub auth_findings: Vec<AuthFinding>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IngestResponse {
    pub batch_id: String,
    pub tls_ingested: usize,
    pub auth_ingested: usize,
    pub alerts_triggered: usize,
}

#[derive(Debug, Deserialize)]
pub struct FindingsQuery {
    pub cluster: Option<String>,
    pub namespace: Option<String>,
    pub verdict: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FleetFindingsResponse {
    pub tls_findings: Vec<TlsSessionObservation>,
    pub auth_findings: Vec<AuthFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SilentDowngradeAlert {
    pub text: String,
    pub event: String,
    pub severity: String,
    pub cluster: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub node_name: String,
    pub container_image: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_lib: Option<String>,
    pub sni: String,
    pub dst_port: u16,
    pub negotiated_group: String,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub timestamp: String,
}

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/v1/telemetry", post(ingest_telemetry))
        .route("/v1/findings", get(get_findings))
        .route("/v1/cbom", get(get_fleet_cbom))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    Router::new()
        .route("/", get(dashboard_index))
        .route("/healthz", get(healthz))
        .merge(protected)
        .with_state(state)
}

async fn require_api_key(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(expected) = state.api_key.as_deref() {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .map(str::trim);

        let authorized = match provided {
            Some(tok) => constant_time_eq(tok.as_bytes(), expected.as_bytes()),
            None => false,
        };

        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn dashboard_index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "pqtrace-server",
        "version": env!("CARGO_PKG_VERSION"),
        "storage": state.store.backend_name(),
        "auth_required": state.api_key.is_some(),
    }))
}

pub fn build_silent_downgrade_alert(
    batch: &TelemetryBatch,
    sess: &TlsSessionObservation,
    timestamp: &str,
) -> SilentDowngradeAlert {
    let img = sess
        .container_image
        .clone()
        .unwrap_or_else(|| "host".to_string());
    let cluster = sess
        .cluster
        .clone()
        .unwrap_or_else(|| batch.cluster.clone());
    let namespace = sess.namespace.clone().or_else(|| batch.namespace.clone());
    let ns_label = namespace.as_deref().unwrap_or("default");
    let rem_label = sess.remediation.as_deref().unwrap_or("Upgrade TLS runtime");

    SilentDowngradeAlert {
        text: format!(
            "[pqtrace] SILENT_CLIENT_DOWNGRADE detected in cluster={cluster} namespace={ns_label}: `{img}` negotiated `{}` to `{}:{}` (remote supports X25519MLKEM768). Fix: {rem_label}",
            sess.negotiated_group_name, sess.sni, sess.dst_port
        ),
        event: "pqtrace.silent_client_downgrade".to_string(),
        severity: "critical".to_string(),
        cluster,
        namespace,
        node_name: batch.node_name.clone(),
        container_image: img,
        runtime_lib: sess.runtime_lib.clone(),
        sni: sess.sni.clone(),
        dst_port: sess.dst_port,
        negotiated_group: sess.negotiated_group_name.clone(),
        verdict: "SILENT_CLIENT_DOWNGRADE".to_string(),
        remediation: sess.remediation.clone(),
        timestamp: timestamp.to_string(),
    }
}

pub async fn dispatch_webhook_alert(
    client: &reqwest::Client,
    webhook_url: &str,
    alert: &SilentDowngradeAlert,
) -> Result<(), String> {
    let resp = client
        .post(webhook_url)
        .json(alert)
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("webhook returned HTTP {}", resp.status()));
    }
    Ok(())
}

async fn ingest_telemetry(
    State(state): State<AppState>,
    Json(batch): Json<TelemetryBatch>,
) -> Result<(StatusCode, Json<IngestResponse>), (StatusCode, String)> {
    let batch_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    state
        .store
        .ingest_batch(&batch, &batch_id, &now)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let mut alerts_to_send = Vec::new();
    {
        let mut seen = state.alerted_downgrades.lock().await;
        for s in &batch.tls_sessions {
            if s.verdict == DowngradeVerdict::SilentClientDowngrade {
                let eff_cluster = s.cluster.clone().unwrap_or_else(|| batch.cluster.clone());
                let key = (
                    eff_cluster,
                    s.container_image
                        .clone()
                        .unwrap_or_else(|| "host".to_string()),
                    s.sni.clone(),
                );
                if seen.insert(key) {
                    alerts_to_send.push(build_silent_downgrade_alert(&batch, s, &now));
                }
            }
        }
    }

    let alerts_triggered = alerts_to_send.len();
    if let Some(url) = state.webhook_url.clone() {
        let client = state.http_client.clone();
        for alert in alerts_to_send {
            let target_url = url.clone();
            let http = client.clone();
            tokio::spawn(async move {
                if let Err(e) = dispatch_webhook_alert(&http, &target_url, &alert).await {
                    tracing::warn!("failed to dispatch silent downgrade webhook: {e}");
                }
            });
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(IngestResponse {
            batch_id,
            tls_ingested: batch.tls_sessions.len(),
            auth_ingested: batch.auth_findings.len(),
            alerts_triggered,
        }),
    ))
}

async fn get_findings(
    State(state): State<AppState>,
    Query(q): Query<FindingsQuery>,
) -> Result<Json<FleetFindingsResponse>, (StatusCode, String)> {
    let resp = state
        .store
        .query_findings(
            q.cluster.as_deref(),
            q.namespace.as_deref(),
            q.verdict.as_deref(),
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(resp))
}

async fn get_fleet_cbom(
    State(state): State<AppState>,
) -> Result<Json<CycloneDxBom>, (StatusCode, String)> {
    let resp = state
        .store
        .query_findings(None, None, None)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(build_cyclonedx_cbom(
        &resp.tls_findings,
        &resp.auth_findings,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use pqtrace_core::pqc::PqcPosture;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tower::ServiceExt;

    fn sample_batch(cluster: &str, namespace: Option<&str>, sni: &str) -> TelemetryBatch {
        TelemetryBatch {
            cluster: cluster.into(),
            namespace: namespace.map(str::to_string),
            node_name: "k8s-worker-01".into(),
            tls_sessions: vec![TlsSessionObservation {
                src_ip: "10.2.0.5".into(),
                src_port: 44120,
                dst_ip: "104.18.7.192".into(),
                dst_port: 443,
                sni: sni.into(),
                ech_detected: false,
                outer_sni_only: false,
                client_offered_groups: vec!["X25519".into()],
                negotiated_group_id: 0x001d,
                negotiated_group_name: "X25519".into(),
                negotiated_version: 0x0304,
                posture: PqcPosture::Priority1EccExit,
                client_hello_bytes: 280,
                server_hello_bytes: 120,
                exceeds_single_mss: false,
                remote_supports_pqc: Some(true),
                verdict: DowngradeVerdict::SilentClientDowngrade,
                container_image: Some("node:20-slim".into()),
                runtime_lib: Some("openssl-3.0.13".into()),
                remediation: Some("Upgrade to node:22.20-slim".into()),
                cluster: Some(cluster.into()),
                namespace: namespace.map(str::to_string),
                pod_name: Some("api-gw-7b9".into()),
                container_id: Some("deadbeef1234".into()),
            }],
            auth_findings: vec![],
        }
    }

    #[tokio::test]
    async fn ingests_telemetry_and_exports_fleet_cbom() {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let app = build_router(AppState::new(store, None, None));

        let batch = sample_batch("prod-us-east", Some("payments"), "api.openai.com");
        let req = Request::builder()
            .method("POST")
            .uri("/v1/telemetry")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&batch).unwrap()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let cbom_req = Request::builder()
            .method("GET")
            .uri("/v1/cbom")
            .body(Body::empty())
            .unwrap();
        let cbom_res = app.clone().oneshot(cbom_req).await.unwrap();
        assert_eq!(cbom_res.status(), StatusCode::OK);

        let dash_req = Request::builder()
            .method("GET")
            .uri("/")
            .body(Body::empty())
            .unwrap();
        let dash_res = app.oneshot(dash_req).await.unwrap();
        assert_eq!(dash_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn enforces_bearer_api_key_and_keeps_healthz_public() {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let app = build_router(AppState::new(store, Some("secret-token-123".into()), None));

        // /healthz remains public
        let hz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz.status(), StatusCode::OK);

        // /v1/findings without Bearer -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/findings")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // /v1/findings with wrong Bearer -> 401
        let wrong = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/findings")
                    .header("authorization", "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        // /v1/telemetry with valid Bearer -> 201
        let batch = sample_batch("prod-eu", Some("checkout"), "api.anthropic.com");
        let ok_post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/telemetry")
                    .header("authorization", "Bearer secret-token-123")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&batch).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_post.status(), StatusCode::CREATED);

        // /v1/findings filtered by cluster & namespace with valid Bearer -> 200
        let ok_get = app
            .oneshot(
                Request::builder()
                    .uri("/v1/findings?cluster=prod-eu&namespace=checkout")
                    .header("authorization", "Bearer secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_get.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(ok_get.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: FleetFindingsResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(parsed.tls_findings.len(), 1);
        assert_eq!(
            parsed.tls_findings[0].namespace.as_deref(),
            Some("checkout")
        );
    }

    #[tokio::test]
    async fn dispatches_webhook_once_per_unique_downgrade_pair() {
        let (tx, mut rx) = mpsc::channel::<SilentDowngradeAlert>(4);
        let mock_app = Router::new().route(
            "/hook",
            post(move |Json(payload): Json<SilentDowngradeAlert>| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(payload).await;
                    StatusCode::OK
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let webhook_url = format!("http://{addr}/hook");
        let app = build_router(AppState::new(store, None, Some(webhook_url)));

        let batch = sample_batch("prod", Some("billing"), "api.openai.com");
        // First ingestion triggers webhook
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/telemetry")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&batch).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::CREATED);

        let alert = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("webhook timed out")
            .expect("webhook channel closed");
        assert_eq!(alert.container_image, "node:20-slim");
        assert_eq!(alert.sni, "api.openai.com");
        assert_eq!(alert.namespace.as_deref(), Some("billing"));
        assert_eq!(alert.verdict, "SILENT_CLIENT_DOWNGRADE");

        // Second ingestion with same (cluster, container_image, sni) must NOT trigger duplicate alert
        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/telemetry")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&batch).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CREATED);
        let r2_body = axum::body::to_bytes(r2.into_body(), 65536).await.unwrap();
        let r2_json: IngestResponse = serde_json::from_slice(&r2_body).unwrap();
        assert_eq!(r2_json.alerts_triggered, 0);

        // Ingestion in a DIFFERENT cluster with same (container_image, sni) MUST trigger a new alert
        let staging_batch = sample_batch("staging", Some("billing"), "api.openai.com");
        let r3 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/telemetry")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&staging_batch).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::CREATED);
        let r3_body = axum::body::to_bytes(r3.into_body(), 65536).await.unwrap();
        let r3_json: IngestResponse = serde_json::from_slice(&r3_body).unwrap();
        assert_eq!(r3_json.alerts_triggered, 1);
    }
}
