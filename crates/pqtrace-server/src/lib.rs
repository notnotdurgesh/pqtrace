use std::sync::{Arc, Mutex};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use pqtrace_cbom::{build_cyclonedx_cbom, cyclonedx::CycloneDxBom};
use pqtrace_core::http_auth::{AuthFinding, AuthKind, AuthPosture};
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_core::pqc::{DowngradeVerdict, PqcPosture};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryBatch {
    pub cluster: String,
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
}

#[derive(Debug, Deserialize)]
pub struct FindingsQuery {
    pub cluster: Option<String>,
    pub verdict: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FleetFindingsResponse {
    pub tls_findings: Vec<TlsSessionObservation>,
    pub auth_findings: Vec<AuthFinding>,
}

pub fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS telemetry_batches (
            id TEXT PRIMARY KEY,
            cluster TEXT NOT NULL,
            node_name TEXT NOT NULL,
            received_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tls_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
            cluster TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            src_port INTEGER NOT NULL,
            dst_ip TEXT NOT NULL,
            dst_port INTEGER NOT NULL,
            sni TEXT NOT NULL,
            ech_detected INTEGER NOT NULL DEFAULT 0,
            outer_sni_only INTEGER NOT NULL DEFAULT 0,
            negotiated_group_id INTEGER NOT NULL,
            negotiated_group_name TEXT NOT NULL,
            negotiated_version INTEGER NOT NULL,
            posture TEXT NOT NULL,
            client_hello_bytes INTEGER NOT NULL,
            server_hello_bytes INTEGER NOT NULL,
            exceeds_single_mss INTEGER NOT NULL DEFAULT 0,
            remote_supports_pqc INTEGER,
            verdict TEXT NOT NULL,
            container_image TEXT,
            runtime_lib TEXT,
            remediation TEXT,
            observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS auth_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
            cluster TEXT NOT NULL,
            protocol TEXT NOT NULL,
            host TEXT,
            kind TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            key_id TEXT,
            posture TEXT NOT NULL,
            suppressed_safe INTEGER NOT NULL DEFAULT 0,
            note TEXT NOT NULL,
            observed_at TEXT NOT NULL
        );
        "#,
    )
}

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard_index))
        .route("/healthz", get(healthz))
        .route("/v1/telemetry", post(ingest_telemetry))
        .route("/v1/findings", get(get_findings))
        .route("/v1/cbom", get(get_fleet_cbom))
        .with_state(state)
}

async fn dashboard_index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "service": "pqtrace-server" }))
}

async fn ingest_telemetry(
    State(state): State<AppState>,
    Json(batch): Json<TelemetryBatch>,
) -> Result<(StatusCode, Json<IngestResponse>), (StatusCode, String)> {
    let batch_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let conn = state
        .db
        .lock()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    conn.execute(
        "INSERT INTO telemetry_batches (id, cluster, node_name, received_at) VALUES (?1, ?2, ?3, ?4)",
        params![batch_id, batch.cluster, batch.node_name, now],
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    for s in &batch.tls_sessions {
        let posture_str = serde_json::to_string(&s.posture).unwrap_or_default();
        let verdict_str = serde_json::to_string(&s.verdict).unwrap_or_default();
        conn.execute(
            r#"
            INSERT INTO tls_findings (
                batch_id, cluster, src_ip, src_port, dst_ip, dst_port, sni,
                ech_detected, outer_sni_only, negotiated_group_id, negotiated_group_name,
                negotiated_version, posture, client_hello_bytes, server_hello_bytes,
                exceeds_single_mss, remote_supports_pqc, verdict, container_image,
                runtime_lib, remediation, observed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)
            "#,
            params![
                batch_id,
                batch.cluster,
                s.src_ip,
                s.src_port,
                s.dst_ip,
                s.dst_port,
                s.sni,
                s.ech_detected as i32,
                s.outer_sni_only as i32,
                s.negotiated_group_id,
                s.negotiated_group_name,
                s.negotiated_version,
                posture_str.trim_matches('"'),
                s.client_hello_bytes as i64,
                s.server_hello_bytes as i64,
                s.exceeds_single_mss as i32,
                s.remote_supports_pqc.map(|b| b as i32),
                verdict_str.trim_matches('"'),
                s.container_image,
                s.runtime_lib,
                s.remediation,
                now
            ],
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }

    for a in &batch.auth_findings {
        let kind_str = serde_json::to_string(&a.kind).unwrap_or_default();
        let posture_str = serde_json::to_string(&a.posture).unwrap_or_default();
        conn.execute(
            r#"
            INSERT INTO auth_findings (
                batch_id, cluster, protocol, host, kind, algorithm, key_id,
                posture, suppressed_safe, note, observed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                batch_id,
                batch.cluster,
                a.protocol,
                a.host,
                kind_str.trim_matches('"'),
                a.algorithm,
                a.key_id,
                posture_str.trim_matches('"'),
                a.suppressed_safe as i32,
                a.note,
                now
            ],
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }

    Ok((
        StatusCode::CREATED,
        Json(IngestResponse {
            batch_id,
            tls_ingested: batch.tls_sessions.len(),
            auth_ingested: batch.auth_findings.len(),
        }),
    ))
}

fn load_findings(
    conn: &Connection,
    cluster_filter: Option<&str>,
    verdict_filter: Option<&str>,
) -> Result<FleetFindingsResponse, String> {
    let mut tls_stmt = conn
        .prepare(
            r#"
            SELECT src_ip, src_port, dst_ip, dst_port, sni, ech_detected, outer_sni_only,
                   negotiated_group_id, negotiated_group_name, negotiated_version, posture,
                   client_hello_bytes, server_hello_bytes, exceeds_single_mss,
                   remote_supports_pqc, verdict, container_image, runtime_lib, remediation, cluster
            FROM tls_findings
            ORDER BY id DESC
            "#,
        )
        .map_err(|e| e.to_string())?;

    let tls_rows = tls_stmt
        .query_map([], |row| {
            let cluster: String = row.get(19)?;
            let posture_raw: String = row.get(10)?;
            let verdict_raw: String = row.get(15)?;
            let posture: PqcPosture = serde_json::from_str(&format!("\"{posture_raw}\""))
                .unwrap_or(PqcPosture::LegacyClassical);
            let verdict: DowngradeVerdict = serde_json::from_str(&format!("\"{verdict_raw}\""))
                .unwrap_or(DowngradeVerdict::LegacyClassical);
            let remote_pqc: Option<i32> = row.get(14)?;

            Ok((
                cluster,
                verdict_raw,
                TlsSessionObservation {
                    src_ip: row.get(0)?,
                    src_port: row.get(1)?,
                    dst_ip: row.get(2)?,
                    dst_port: row.get(3)?,
                    sni: row.get(4)?,
                    ech_detected: row.get::<_, i32>(5)? != 0,
                    outer_sni_only: row.get::<_, i32>(6)? != 0,
                    client_offered_groups: vec![],
                    negotiated_group_id: row.get(7)?,
                    negotiated_group_name: row.get(8)?,
                    negotiated_version: row.get(9)?,
                    posture,
                    client_hello_bytes: row.get::<_, i64>(11)? as usize,
                    server_hello_bytes: row.get::<_, i64>(12)? as usize,
                    exceeds_single_mss: row.get::<_, i32>(13)? != 0,
                    remote_supports_pqc: remote_pqc.map(|v| v != 0),
                    verdict,
                    container_image: row.get(16)?,
                    runtime_lib: row.get(17)?,
                    remediation: row.get(18)?,
                },
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut tls_findings = Vec::new();
    for item in tls_rows {
        let (cluster, vraw, obs) = item.map_err(|e| e.to_string())?;
        if let Some(cf) = cluster_filter {
            if cluster != cf {
                continue;
            }
        }
        if let Some(vf) = verdict_filter {
            if !vraw.eq_ignore_ascii_case(vf) {
                continue;
            }
        }
        tls_findings.push(obs);
    }

    let mut auth_stmt = conn
        .prepare(
            r#"
            SELECT protocol, host, kind, algorithm, key_id, posture, suppressed_safe, note, cluster
            FROM auth_findings
            ORDER BY id DESC
            "#,
        )
        .map_err(|e| e.to_string())?;

    let auth_rows = auth_stmt
        .query_map([], |row| {
            let cluster: String = row.get(8)?;
            let kind_raw: String = row.get(2)?;
            let posture_raw: String = row.get(5)?;
            let kind: AuthKind =
                serde_json::from_str(&format!("\"{kind_raw}\"")).unwrap_or(AuthKind::JwtBearer);
            let posture: AuthPosture =
                serde_json::from_str(&format!("\"{posture_raw}\"")).unwrap_or(AuthPosture::Unknown);
            Ok((
                cluster,
                AuthFinding {
                    protocol: row.get(0)?,
                    host: row.get(1)?,
                    kind,
                    algorithm: row.get(3)?,
                    key_id: row.get(4)?,
                    posture,
                    suppressed_safe: row.get::<_, i32>(6)? != 0,
                    note: row.get(7)?,
                },
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut auth_findings = Vec::new();
    for item in auth_rows {
        let (cluster, f) = item.map_err(|e| e.to_string())?;
        if let Some(cf) = cluster_filter {
            if cluster != cf {
                continue;
            }
        }
        auth_findings.push(f);
    }

    Ok(FleetFindingsResponse {
        tls_findings,
        auth_findings,
    })
}

async fn get_findings(
    State(state): State<AppState>,
    Query(q): Query<FindingsQuery>,
) -> Result<Json<FleetFindingsResponse>, (StatusCode, String)> {
    let conn = state
        .db
        .lock()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let resp = load_findings(&conn, q.cluster.as_deref(), q.verdict.as_deref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(resp))
}

async fn get_fleet_cbom(
    State(state): State<AppState>,
) -> Result<Json<CycloneDxBom>, (StatusCode, String)> {
    let conn = state
        .db
        .lock()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let resp =
        load_findings(&conn, None, None).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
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
    use tower::ServiceExt;

    #[tokio::test]
    async fn ingests_telemetry_and_exports_fleet_cbom() {
        let conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();
        let app = build_router(AppState {
            db: Arc::new(Mutex::new(conn)),
        });

        let batch = TelemetryBatch {
            cluster: "prod-us-east".into(),
            node_name: "k8s-worker-01".into(),
            tls_sessions: vec![TlsSessionObservation {
                src_ip: "10.2.0.5".into(),
                src_port: 44120,
                dst_ip: "104.18.7.192".into(),
                dst_port: 443,
                sni: "api.openai.com".into(),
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
            }],
            auth_findings: vec![],
        };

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
}
