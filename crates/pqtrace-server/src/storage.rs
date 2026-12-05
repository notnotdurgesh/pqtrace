use std::collections::HashSet;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use pqtrace_core::http_auth::{AuthFinding, AuthKind, AuthPosture};
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_core::pqc::{DowngradeVerdict, PqcPosture};
use rusqlite::{params, Connection};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

use crate::{FleetFindingsResponse, TelemetryBatch};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type DowngradeTupleSet = HashSet<(String, String, String)>;

/// Dual storage backend trait supporting SQLite (default single-node) and PostgreSQL (multi-replica).
pub trait TelemetryStore: Send + Sync {
    fn backend_name(&self) -> &'static str;

    fn ingest_batch<'a>(
        &'a self,
        batch: &'a TelemetryBatch,
        batch_id: &'a str,
        observed_at: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn query_findings<'a>(
        &'a self,
        cluster: Option<&'a str>,
        namespace: Option<&'a str>,
        verdict: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FleetFindingsResponse, String>>;

    fn load_seen_downgrade_pairs(&self) -> BoxFuture<'_, Result<DowngradeTupleSet, String>>;
}

/// Opens either a SQLite store (`sqlite://...`, `:memory:`, or bare path) or PostgreSQL (`postgres://...`).
pub async fn open_store(db_url: &str) -> Result<Arc<dyn TelemetryStore>, String> {
    let trimmed = db_url.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        let store = PostgresStore::connect(trimmed).await?;
        Ok(Arc::new(store))
    } else if trimmed == ":memory:"
        || trimmed == "sqlite::memory:"
        || trimmed == "sqlite://:memory:"
    {
        let store = SqliteStore::open_in_memory().map_err(|e| e.to_string())?;
        Ok(Arc::new(store))
    } else {
        let path_str = trimmed
            .strip_prefix("sqlite:///")
            .map(|rest| format!("/{rest}"))
            .or_else(|| trimmed.strip_prefix("sqlite://").map(str::to_string))
            .unwrap_or_else(|| trimmed.to_string());
        // On Windows, `sqlite:///C:/path` strips to `/C:/path`; normalize leading slash before drive letter.
        let normalized = normalize_sqlite_path(&path_str);
        let store = SqliteStore::open(Path::new(&normalized)).map_err(|e| e.to_string())?;
        Ok(Arc::new(store))
    }
}

fn normalize_sqlite_path(p: &str) -> String {
    let bytes = p.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        p[1..].to_string()
    } else {
        p.to_string()
    }
}

pub fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS telemetry_batches (
            id TEXT PRIMARY KEY,
            cluster TEXT NOT NULL,
            namespace TEXT,
            node_name TEXT NOT NULL,
            received_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tls_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
            cluster TEXT NOT NULL,
            namespace TEXT,
            pod_name TEXT,
            container_id TEXT,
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
            namespace TEXT,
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
    )?;

    // Idempotent column migrations for existing v0.1.0 SQLite databases
    for stmt in [
        "ALTER TABLE telemetry_batches ADD COLUMN namespace TEXT",
        "ALTER TABLE tls_findings ADD COLUMN namespace TEXT",
        "ALTER TABLE tls_findings ADD COLUMN pod_name TEXT",
        "ALTER TABLE tls_findings ADD COLUMN container_id TEXT",
        "ALTER TABLE auth_findings ADD COLUMN namespace TEXT",
    ] {
        let _ = conn.execute(stmt, []);
    }

    Ok(())
}

pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        init_db(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        init_db(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn from_connection(conn: Connection) -> rusqlite::Result<Self> {
        init_db(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl TelemetryStore for SqliteStore {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn ingest_batch<'a>(
        &'a self,
        batch: &'a TelemetryBatch,
        batch_id: &'a str,
        observed_at: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let conn = self.conn.lock().map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO telemetry_batches (id, cluster, namespace, node_name, received_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![batch_id, batch.cluster, batch.namespace, batch.node_name, observed_at],
            )
            .map_err(|e| e.to_string())?;

            for s in &batch.tls_sessions {
                let posture_str = serde_json::to_string(&s.posture).unwrap_or_default();
                let verdict_str = serde_json::to_string(&s.verdict).unwrap_or_default();
                let eff_cluster = s.cluster.as_deref().unwrap_or(&batch.cluster);
                let eff_ns = s.namespace.as_deref().or(batch.namespace.as_deref());
                conn.execute(
                    r#"
                    INSERT INTO tls_findings (
                        batch_id, cluster, namespace, pod_name, container_id,
                        src_ip, src_port, dst_ip, dst_port, sni,
                        ech_detected, outer_sni_only, negotiated_group_id, negotiated_group_name,
                        negotiated_version, posture, client_hello_bytes, server_hello_bytes,
                        exceeds_single_mss, remote_supports_pqc, verdict, container_image,
                        runtime_lib, remediation, observed_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)
                    "#,
                    params![
                        batch_id,
                        eff_cluster,
                        eff_ns,
                        s.pod_name,
                        s.container_id,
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
                        observed_at
                    ],
                )
                .map_err(|e| e.to_string())?;
            }

            for a in &batch.auth_findings {
                let kind_str = serde_json::to_string(&a.kind).unwrap_or_default();
                let posture_str = serde_json::to_string(&a.posture).unwrap_or_default();
                let eff_cluster = a.cluster.as_deref().unwrap_or(&batch.cluster);
                let eff_ns = a.namespace.as_deref().or(batch.namespace.as_deref());
                conn.execute(
                    r#"
                    INSERT INTO auth_findings (
                        batch_id, cluster, namespace, protocol, host, kind, algorithm, key_id,
                        posture, suppressed_safe, note, observed_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                    "#,
                    params![
                        batch_id,
                        eff_cluster,
                        eff_ns,
                        a.protocol,
                        a.host,
                        kind_str.trim_matches('"'),
                        a.algorithm,
                        a.key_id,
                        posture_str.trim_matches('"'),
                        a.suppressed_safe as i32,
                        a.note,
                        observed_at
                    ],
                )
                .map_err(|e| e.to_string())?;
            }

            Ok(())
        })
    }

    fn query_findings<'a>(
        &'a self,
        cluster: Option<&'a str>,
        namespace: Option<&'a str>,
        verdict: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FleetFindingsResponse, String>> {
        Box::pin(async move {
            let conn = self.conn.lock().map_err(|e| e.to_string())?;
            let mut tls_stmt = conn
                .prepare(
                    r#"
                    SELECT src_ip, src_port, dst_ip, dst_port, sni, ech_detected, outer_sni_only,
                           negotiated_group_id, negotiated_group_name, negotiated_version, posture,
                           client_hello_bytes, server_hello_bytes, exceeds_single_mss,
                           remote_supports_pqc, verdict, container_image, runtime_lib, remediation,
                           cluster, namespace, pod_name, container_id
                    FROM tls_findings
                    ORDER BY id DESC
                    "#,
                )
                .map_err(|e| e.to_string())?;

            let tls_rows = tls_stmt
                .query_map([], |row| {
                    let row_cluster: String = row.get(19)?;
                    let row_ns: Option<String> = row.get(20)?;
                    let posture_raw: String = row.get(10)?;
                    let verdict_raw: String = row.get(15)?;
                    let posture: PqcPosture = serde_json::from_str(&format!("\"{posture_raw}\""))
                        .unwrap_or(PqcPosture::LegacyClassical);
                    let verdict_enum: DowngradeVerdict =
                        serde_json::from_str(&format!("\"{verdict_raw}\""))
                            .unwrap_or(DowngradeVerdict::LegacyClassical);
                    let remote_pqc: Option<i32> = row.get(14)?;

                    Ok((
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
                            verdict: verdict_enum,
                            container_image: row.get(16)?,
                            runtime_lib: row.get(17)?,
                            remediation: row.get(18)?,
                            cluster: Some(row_cluster),
                            namespace: row_ns,
                            pod_name: row.get(21)?,
                            container_id: row.get(22)?,
                        },
                    ))
                })
                .map_err(|e| e.to_string())?;

            let mut tls_findings = Vec::new();
            for item in tls_rows {
                let (vraw, obs) = item.map_err(|e| e.to_string())?;
                if !matches_filters(
                    obs.cluster.as_deref(),
                    obs.namespace.as_deref(),
                    Some(&vraw),
                    cluster,
                    namespace,
                    verdict,
                ) {
                    continue;
                }
                tls_findings.push(obs);
            }

            let mut auth_stmt = conn
                .prepare(
                    r#"
                    SELECT protocol, host, kind, algorithm, key_id, posture, suppressed_safe, note, cluster, namespace
                    FROM auth_findings
                    ORDER BY id DESC
                    "#,
                )
                .map_err(|e| e.to_string())?;

            let auth_rows = auth_stmt
                .query_map([], |row| {
                    let row_cluster: String = row.get(8)?;
                    let row_ns: Option<String> = row.get(9)?;
                    let kind_raw: String = row.get(2)?;
                    let posture_raw: String = row.get(5)?;
                    let kind: AuthKind = serde_json::from_str(&format!("\"{kind_raw}\""))
                        .unwrap_or(AuthKind::JwtBearer);
                    let posture: AuthPosture = serde_json::from_str(&format!("\"{posture_raw}\""))
                        .unwrap_or(AuthPosture::Unknown);
                    Ok(AuthFinding {
                        protocol: row.get(0)?,
                        host: row.get(1)?,
                        kind,
                        algorithm: row.get(3)?,
                        key_id: row.get(4)?,
                        posture,
                        suppressed_safe: row.get::<_, i32>(6)? != 0,
                        note: row.get(7)?,
                        cluster: Some(row_cluster),
                        namespace: row_ns,
                    })
                })
                .map_err(|e| e.to_string())?;

            let mut auth_findings = Vec::new();
            for item in auth_rows {
                let f = item.map_err(|e| e.to_string())?;
                if !matches_filters(
                    f.cluster.as_deref(),
                    f.namespace.as_deref(),
                    None,
                    cluster,
                    namespace,
                    None,
                ) {
                    continue;
                }
                auth_findings.push(f);
            }

            Ok(FleetFindingsResponse {
                tls_findings,
                auth_findings,
            })
        })
    }

    fn load_seen_downgrade_pairs(&self) -> BoxFuture<'_, Result<DowngradeTupleSet, String>> {
        Box::pin(async move {
            let conn = self.conn.lock().map_err(|e| e.to_string())?;
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT cluster, COALESCE(container_image, 'host'), sni FROM tls_findings WHERE verdict = 'SILENT_CLIENT_DOWNGRADE'",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let cluster: String = row.get(0)?;
                    let img: String = row.get(1)?;
                    let sni: String = row.get(2)?;
                    Ok((cluster, img, sni))
                })
                .map_err(|e| e.to_string())?;
            let mut out = HashSet::new();
            for row in rows {
                out.insert(row.map_err(|e| e.to_string())?);
            }
            Ok(out)
        })
    }
}

pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    pub async fn connect(url: &str) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await
            .map_err(|e| format!("failed to connect to PostgreSQL: {e}"))?;
        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    async fn init_schema(&self) -> Result<(), String> {
        let ddl = [
            r#"
            CREATE TABLE IF NOT EXISTS telemetry_batches (
                id TEXT PRIMARY KEY,
                cluster TEXT NOT NULL,
                namespace TEXT,
                node_name TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            "#,
            r#"
            CREATE TABLE IF NOT EXISTS tls_findings (
                id BIGSERIAL PRIMARY KEY,
                batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
                cluster TEXT NOT NULL,
                namespace TEXT,
                pod_name TEXT,
                container_id TEXT,
                src_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                sni TEXT NOT NULL,
                ech_detected BOOLEAN NOT NULL DEFAULT FALSE,
                outer_sni_only BOOLEAN NOT NULL DEFAULT FALSE,
                negotiated_group_id INTEGER NOT NULL,
                negotiated_group_name TEXT NOT NULL,
                negotiated_version INTEGER NOT NULL,
                posture TEXT NOT NULL,
                client_hello_bytes BIGINT NOT NULL,
                server_hello_bytes BIGINT NOT NULL,
                exceeds_single_mss BOOLEAN NOT NULL DEFAULT FALSE,
                remote_supports_pqc BOOLEAN,
                verdict TEXT NOT NULL,
                container_image TEXT,
                runtime_lib TEXT,
                remediation TEXT,
                observed_at TEXT NOT NULL
            )
            "#,
            r#"
            CREATE TABLE IF NOT EXISTS auth_findings (
                id BIGSERIAL PRIMARY KEY,
                batch_id TEXT NOT NULL REFERENCES telemetry_batches(id),
                cluster TEXT NOT NULL,
                namespace TEXT,
                protocol TEXT NOT NULL,
                host TEXT,
                kind TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                key_id TEXT,
                posture TEXT NOT NULL,
                suppressed_safe BOOLEAN NOT NULL DEFAULT FALSE,
                note TEXT NOT NULL,
                observed_at TEXT NOT NULL
            )
            "#,
        ];

        for stmt in ddl {
            sqlx::query(stmt)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("postgres schema init error: {e}"))?;
        }
        Ok(())
    }
}

impl TelemetryStore for PostgresStore {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    fn ingest_batch<'a>(
        &'a self,
        batch: &'a TelemetryBatch,
        batch_id: &'a str,
        observed_at: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO telemetry_batches (id, cluster, namespace, node_name, received_at) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(batch_id)
            .bind(&batch.cluster)
            .bind(&batch.namespace)
            .bind(&batch.node_name)
            .bind(observed_at)
            .execute(&self.pool)
            .await
            .map_err(|e| e.to_string())?;

            for s in &batch.tls_sessions {
                let posture_str = serde_json::to_string(&s.posture).unwrap_or_default();
                let verdict_str = serde_json::to_string(&s.verdict).unwrap_or_default();
                let eff_cluster = s.cluster.as_deref().unwrap_or(&batch.cluster);
                let eff_ns = s.namespace.as_deref().or(batch.namespace.as_deref());
                sqlx::query(
                    r#"
                    INSERT INTO tls_findings (
                        batch_id, cluster, namespace, pod_name, container_id,
                        src_ip, src_port, dst_ip, dst_port, sni,
                        ech_detected, outer_sni_only, negotiated_group_id, negotiated_group_name,
                        negotiated_version, posture, client_hello_bytes, server_hello_bytes,
                        exceeds_single_mss, remote_supports_pqc, verdict, container_image,
                        runtime_lib, remediation, observed_at
                    ) VALUES (
                        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                        $11, $12, $13, $14, $15, $16, $17, $18, $19, $20,
                        $21, $22, $23, $24, $25
                    )
                    "#,
                )
                .bind(batch_id)
                .bind(eff_cluster)
                .bind(eff_ns)
                .bind(&s.pod_name)
                .bind(&s.container_id)
                .bind(&s.src_ip)
                .bind(s.src_port as i32)
                .bind(&s.dst_ip)
                .bind(s.dst_port as i32)
                .bind(&s.sni)
                .bind(s.ech_detected)
                .bind(s.outer_sni_only)
                .bind(s.negotiated_group_id as i32)
                .bind(&s.negotiated_group_name)
                .bind(s.negotiated_version as i32)
                .bind(posture_str.trim_matches('"'))
                .bind(s.client_hello_bytes as i64)
                .bind(s.server_hello_bytes as i64)
                .bind(s.exceeds_single_mss)
                .bind(s.remote_supports_pqc)
                .bind(verdict_str.trim_matches('"'))
                .bind(&s.container_image)
                .bind(&s.runtime_lib)
                .bind(&s.remediation)
                .bind(observed_at)
                .execute(&self.pool)
                .await
                .map_err(|e| e.to_string())?;
            }

            for a in &batch.auth_findings {
                let kind_str = serde_json::to_string(&a.kind).unwrap_or_default();
                let posture_str = serde_json::to_string(&a.posture).unwrap_or_default();
                let eff_cluster = a.cluster.as_deref().unwrap_or(&batch.cluster);
                let eff_ns = a.namespace.as_deref().or(batch.namespace.as_deref());
                sqlx::query(
                    r#"
                    INSERT INTO auth_findings (
                        batch_id, cluster, namespace, protocol, host, kind, algorithm, key_id,
                        posture, suppressed_safe, note, observed_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                    "#,
                )
                .bind(batch_id)
                .bind(eff_cluster)
                .bind(eff_ns)
                .bind(&a.protocol)
                .bind(&a.host)
                .bind(kind_str.trim_matches('"'))
                .bind(&a.algorithm)
                .bind(&a.key_id)
                .bind(posture_str.trim_matches('"'))
                .bind(a.suppressed_safe)
                .bind(&a.note)
                .bind(observed_at)
                .execute(&self.pool)
                .await
                .map_err(|e| e.to_string())?;
            }

            Ok(())
        })
    }

    fn query_findings<'a>(
        &'a self,
        cluster: Option<&'a str>,
        namespace: Option<&'a str>,
        verdict: Option<&'a str>,
    ) -> BoxFuture<'a, Result<FleetFindingsResponse, String>> {
        Box::pin(async move {
            let tls_rows = sqlx::query(
                r#"
                SELECT src_ip, src_port, dst_ip, dst_port, sni, ech_detected, outer_sni_only,
                       negotiated_group_id, negotiated_group_name, negotiated_version, posture,
                       client_hello_bytes, server_hello_bytes, exceeds_single_mss,
                       remote_supports_pqc, verdict, container_image, runtime_lib, remediation,
                       cluster, namespace, pod_name, container_id
                FROM tls_findings
                ORDER BY id DESC
                "#,
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| e.to_string())?;

            let mut tls_findings = Vec::new();
            for row in tls_rows {
                let row_cluster: String = row.try_get(19).map_err(|e| e.to_string())?;
                let row_ns: Option<String> = row.try_get(20).map_err(|e| e.to_string())?;
                let posture_raw: String = row.try_get(10).map_err(|e| e.to_string())?;
                let verdict_raw: String = row.try_get(15).map_err(|e| e.to_string())?;
                if !matches_filters(
                    Some(&row_cluster),
                    row_ns.as_deref(),
                    Some(&verdict_raw),
                    cluster,
                    namespace,
                    verdict,
                ) {
                    continue;
                }
                let posture: PqcPosture = serde_json::from_str(&format!("\"{posture_raw}\""))
                    .unwrap_or(PqcPosture::LegacyClassical);
                let verdict_enum: DowngradeVerdict =
                    serde_json::from_str(&format!("\"{verdict_raw}\""))
                        .unwrap_or(DowngradeVerdict::LegacyClassical);

                tls_findings.push(TlsSessionObservation {
                    src_ip: row.try_get(0).map_err(|e| e.to_string())?,
                    src_port: row.try_get::<i32, _>(1).map_err(|e| e.to_string())? as u16,
                    dst_ip: row.try_get(2).map_err(|e| e.to_string())?,
                    dst_port: row.try_get::<i32, _>(3).map_err(|e| e.to_string())? as u16,
                    sni: row.try_get(4).map_err(|e| e.to_string())?,
                    ech_detected: row.try_get(5).map_err(|e| e.to_string())?,
                    outer_sni_only: row.try_get(6).map_err(|e| e.to_string())?,
                    client_offered_groups: vec![],
                    negotiated_group_id: row.try_get::<i32, _>(7).map_err(|e| e.to_string())?
                        as u16,
                    negotiated_group_name: row.try_get(8).map_err(|e| e.to_string())?,
                    negotiated_version: row.try_get::<i32, _>(9).map_err(|e| e.to_string())? as u16,
                    posture,
                    client_hello_bytes: row.try_get::<i64, _>(11).map_err(|e| e.to_string())?
                        as usize,
                    server_hello_bytes: row.try_get::<i64, _>(12).map_err(|e| e.to_string())?
                        as usize,
                    exceeds_single_mss: row.try_get(13).map_err(|e| e.to_string())?,
                    remote_supports_pqc: row.try_get(14).map_err(|e| e.to_string())?,
                    verdict: verdict_enum,
                    container_image: row.try_get(16).map_err(|e| e.to_string())?,
                    runtime_lib: row.try_get(17).map_err(|e| e.to_string())?,
                    remediation: row.try_get(18).map_err(|e| e.to_string())?,
                    cluster: Some(row_cluster),
                    namespace: row_ns,
                    pod_name: row.try_get(21).map_err(|e| e.to_string())?,
                    container_id: row.try_get(22).map_err(|e| e.to_string())?,
                });
            }

            let auth_rows = sqlx::query(
                r#"
                SELECT protocol, host, kind, algorithm, key_id, posture, suppressed_safe, note, cluster, namespace
                FROM auth_findings
                ORDER BY id DESC
                "#,
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| e.to_string())?;

            let mut auth_findings = Vec::new();
            for row in auth_rows {
                let row_cluster: String = row.try_get(8).map_err(|e| e.to_string())?;
                let row_ns: Option<String> = row.try_get(9).map_err(|e| e.to_string())?;
                if !matches_filters(
                    Some(&row_cluster),
                    row_ns.as_deref(),
                    None,
                    cluster,
                    namespace,
                    None,
                ) {
                    continue;
                }
                let kind_raw: String = row.try_get(2).map_err(|e| e.to_string())?;
                let posture_raw: String = row.try_get(5).map_err(|e| e.to_string())?;
                let kind: AuthKind =
                    serde_json::from_str(&format!("\"{kind_raw}\"")).unwrap_or(AuthKind::JwtBearer);
                let posture: AuthPosture = serde_json::from_str(&format!("\"{posture_raw}\""))
                    .unwrap_or(AuthPosture::Unknown);
                auth_findings.push(AuthFinding {
                    protocol: row.try_get(0).map_err(|e| e.to_string())?,
                    host: row.try_get(1).map_err(|e| e.to_string())?,
                    kind,
                    algorithm: row.try_get(3).map_err(|e| e.to_string())?,
                    key_id: row.try_get(4).map_err(|e| e.to_string())?,
                    posture,
                    suppressed_safe: row.try_get(6).map_err(|e| e.to_string())?,
                    note: row.try_get(7).map_err(|e| e.to_string())?,
                    cluster: Some(row_cluster),
                    namespace: row_ns,
                });
            }

            Ok(FleetFindingsResponse {
                tls_findings,
                auth_findings,
            })
        })
    }

    fn load_seen_downgrade_pairs(&self) -> BoxFuture<'_, Result<DowngradeTupleSet, String>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT DISTINCT cluster, COALESCE(container_image, 'host'), sni FROM tls_findings WHERE verdict = 'SILENT_CLIENT_DOWNGRADE'",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
            let mut out = HashSet::new();
            for row in rows {
                let cluster: String = row.try_get(0).map_err(|e| e.to_string())?;
                let img: String = row.try_get(1).map_err(|e| e.to_string())?;
                let sni: String = row.try_get(2).map_err(|e| e.to_string())?;
                out.insert((cluster, img, sni));
            }
            Ok(out)
        })
    }
}

fn matches_filters(
    row_cluster: Option<&str>,
    row_namespace: Option<&str>,
    row_verdict: Option<&str>,
    cluster_filter: Option<&str>,
    namespace_filter: Option<&str>,
    verdict_filter: Option<&str>,
) -> bool {
    if let Some(cf) = cluster_filter.filter(|s| !s.is_empty()) {
        if row_cluster != Some(cf) {
            return false;
        }
    }
    if let Some(nf) = namespace_filter.filter(|s| !s.is_empty()) {
        if row_namespace != Some(nf) {
            return false;
        }
    }
    if let Some(vf) = verdict_filter.filter(|s| !s.is_empty()) {
        if let Some(rv) = row_verdict {
            if !rv.eq_ignore_ascii_case(vf) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn opens_sqlite_uris_and_normalizes_windows_paths() {
        let s1 = open_store("sqlite://:memory:").await.unwrap();
        assert_eq!(s1.backend_name(), "sqlite");

        let s2 = open_store(":memory:").await.unwrap();
        assert_eq!(s2.backend_name(), "sqlite");

        assert_eq!(
            normalize_sqlite_path("/C:/data/pqtrace.db"),
            "C:/data/pqtrace.db"
        );
        assert_eq!(
            normalize_sqlite_path("/var/lib/pqtrace.db"),
            "/var/lib/pqtrace.db"
        );
    }
}
