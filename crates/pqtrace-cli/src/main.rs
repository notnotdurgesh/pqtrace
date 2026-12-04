mod docker_audit;
mod fix_repo;
mod telemetry;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::{Cell, Color, Table};
use pqtrace_cbom::{build_cyclonedx_cbom, build_sarif_report, export_prometheus_metrics};
use pqtrace_core::http_auth::AuthFinding;
use pqtrace_core::pcap::{analyze_pcap_bytes, TlsSessionObservation};
use pqtrace_core::pqc::{compute_verdict, DowngradeVerdict, PqcPosture};
use pqtrace_core::remediation::{suggest_remediation, RuntimeFingerprint};
use pqtrace_probe::{PqcWireProber, ProbeConfig};
use pqtrace_server::{build_router, init_db, AppState};
use rusqlite::Connection;
use tokio::net::TcpListener;

/// Embedded synthetic `.pcap` fixture powering zero-setup offline `pqtrace demo`.
const DEMO_PCAP: &[u8] = include_bytes!("../fixtures/demo_capture.pcap");

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Cyclonedx,
    Sarif,
    Prom,
}

#[derive(Parser)]
#[command(
    name = "pqtrace",
    version,
    about = "Runtime Cryptographic Observability & Silent-Downgrade Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Zero-setup offline demo using embedded synthetic .pcap fixtures (works on any OS without root/eBPF)
    Demo {
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, env = "PQTRACE_ENDPOINT")]
        endpoint: Option<String>,
        #[arg(long, default_value = "demo-cluster")]
        cluster: String,
        #[arg(long, default_value = "pqtrace-demo")]
        node_name: String,
    },
    /// Probe live remote endpoints for RFC 10024 hybrid PQC (X25519MLKEM768) support
    Probe {
        #[arg(required = true)]
        targets: Vec<String>,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        #[arg(long)]
        probe_private: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[arg(long, env = "PQTRACE_ENDPOINT")]
        endpoint: Option<String>,
        #[arg(long, default_value = "local")]
        cluster: String,
        #[arg(long, default_value = "pqtrace-probe")]
        node_name: String,
    },
    /// Analyze a .pcap or .pcapng capture for silent PQC downgrades, ECH, and JWT/webhook auth headers
    ScanPcap {
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        no_active_probe: bool,
        #[arg(long)]
        probe_private: bool,
        #[arg(long)]
        fail_on_downgrade: bool,
        #[arg(long, env = "PQTRACE_ENDPOINT")]
        endpoint: Option<String>,
        #[arg(long, default_value = "local")]
        cluster: String,
        #[arg(long, default_value = "pqtrace-pcap")]
        node_name: String,
    },
    /// Audit Docker Hub / local container images via a cross-platform `--network container:<id>` capture sidecar
    DockerAudit {
        images: Vec<String>,
        #[arg(long, default_value = "api.openai.com:443")]
        target: Vec<String>,
        #[arg(long, default_value = "alpine:3.20")]
        capture_image: String,
        #[arg(long)]
        matrix: Option<PathBuf>,
        #[arg(long, alias = "out-md")]
        report_md: Option<PathBuf>,
        #[arg(long, alias = "out-json")]
        report_json: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[arg(long)]
        fail_on_downgrade: bool,
        #[arg(long, env = "PQTRACE_ENDPOINT")]
        endpoint: Option<String>,
        #[arg(long, default_value = "docker-audit")]
        cluster: String,
        #[arg(long, default_value = "docker-desktop")]
        node_name: String,
    },
    /// Scan a repository for quantum-downgrading Dockerfiles & Terraform TLS policies and generate/apply fixes
    FixRepo {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        diff: bool,
        #[arg(long)]
        pr_body: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
    /// Run the Control Plane telemetry collector and embedded web dashboard
    Server {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        #[arg(long, default_value = "pqtrace.db")]
        db: PathBuf,
    },
    /// Attach Linux Aya eBPF daemon (TC + SSL_write uprobe) for live node observability
    Scan {
        /// Optional path to compiled pqtrace-ebpf ELF object
        #[arg(long)]
        ebpf_obj: Option<PathBuf>,
        /// Network interface to attach TC classifier on (Linux)
        #[arg(long, default_value = "eth0")]
        iface: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Demo {
            format,
            out,
            endpoint,
            cluster,
            node_name,
        } => run_demo(format, out, endpoint, &cluster, &node_name).await,
        Commands::Probe {
            targets,
            timeout_ms,
            probe_private,
            format,
            endpoint,
            cluster,
            node_name,
        } => {
            run_probe(
                &targets,
                timeout_ms,
                probe_private,
                format,
                endpoint,
                &cluster,
                &node_name,
            )
            .await
        }
        Commands::ScanPcap {
            file,
            format,
            out,
            no_active_probe,
            probe_private,
            fail_on_downgrade,
            endpoint,
            cluster,
            node_name,
        } => {
            run_scan_pcap(
                &file,
                format,
                out,
                no_active_probe,
                probe_private,
                fail_on_downgrade,
                endpoint,
                &cluster,
                &node_name,
            )
            .await
        }
        Commands::DockerAudit {
            images,
            target,
            capture_image,
            matrix,
            report_md,
            report_json,
            format,
            fail_on_downgrade,
            endpoint,
            cluster,
            node_name,
        } => {
            run_docker_audit_cmd(
                images,
                target,
                capture_image,
                matrix,
                report_md,
                report_json,
                format,
                fail_on_downgrade,
                endpoint,
                &cluster,
                &node_name,
            )
            .await
        }
        Commands::FixRepo {
            path,
            apply,
            diff,
            pr_body,
            format,
        } => run_fix_repo(&path, apply, diff, pr_body, format),
        Commands::Server { host, port, db } => run_server(&host, port, &db).await,
        Commands::Scan { ebpf_obj, iface } => run_ebpf_scan(ebpf_obj, &iface),
    }
}

async fn maybe_ship_telemetry(
    endpoint: Option<&str>,
    cluster: &str,
    node_name: &str,
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) {
    if let Some(ep) = endpoint {
        match telemetry::post_telemetry(ep, cluster, node_name, tls_sessions, auth_findings).await {
            Ok(()) => eprintln!(
                "shipped {} TLS + {} auth findings to {ep}",
                tls_sessions.len(),
                auth_findings.len()
            ),
            Err(e) => eprintln!("warning: telemetry upload to {ep} failed: {e}"),
        }
    }
}

async fn run_demo(
    format: OutputFormat,
    out: Option<PathBuf>,
    endpoint: Option<String>,
    cluster: &str,
    node_name: &str,
) -> ExitCode {
    let mut analysis = match analyze_pcap_bytes(DEMO_PCAP) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("error parsing embedded demo pcap: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mock_remote_pqc: HashMap<&str, bool> = HashMap::from([
        ("api.openai.com", true),
        ("api.anthropic.com", true),
        ("generativelanguage.googleapis.com", true),
        ("legacy-bank.example.com", false),
    ]);

    for sess in &mut analysis.tls_sessions {
        let (img, lib) = match sess.sni.as_str() {
            "api.openai.com" => ("node:20-slim", "openssl-3.0.13"),
            "api.anthropic.com" => ("node:22.20-slim", "openssl-3.5.0"),
            "generativelanguage.googleapis.com" => ("python:3.12-slim", "openssl-3.0.15"),
            "cloudflare-ech.com" => ("rust-worker:1.98", "rustls-aws-lc"),
            _ => ("alpine:3.20", "openssl-3.3.2"),
        };
        sess.container_image = Some(img.to_string());
        sess.runtime_lib = Some(lib.to_string());

        let remote_pqc = mock_remote_pqc.get(sess.sni.as_str()).copied();
        sess.remote_supports_pqc = remote_pqc;
        sess.verdict = compute_verdict(sess.posture, sess.ech_detected, remote_pqc);

        if matches!(
            sess.verdict,
            DowngradeVerdict::SilentClientDowngrade
                | DowngradeVerdict::Priority1EccExit
                | DowngradeVerdict::LegacyClassical
        ) {
            sess.remediation = Some(suggest_remediation(&RuntimeFingerprint {
                container_image: Some(img.to_string()),
                runtime_lib: Some(lib.to_string()),
                openssl_version: lib.strip_prefix("openssl-").map(str::to_string),
                go_version: None,
            }));
        }
    }

    maybe_ship_telemetry(
        endpoint.as_deref(),
        cluster,
        node_name,
        &analysis.tls_sessions,
        &analysis.auth_findings,
    )
    .await;

    if matches!(format, OutputFormat::Table) {
        println!(
            "pqtrace offline demo ({} packets parsed from embedded fixture)\n",
            analysis.packets_parsed
        );
    }

    emit_output(format, out, &analysis.tls_sessions, &analysis.auth_findings)
}

async fn run_probe(
    targets: &[String],
    timeout_ms: u64,
    probe_private: bool,
    format: OutputFormat,
    endpoint: Option<String>,
    cluster: &str,
    node_name: &str,
) -> ExitCode {
    let prober = PqcWireProber::new(ProbeConfig {
        timeout: std::time::Duration::from_millis(timeout_ms),
        allow_private_ips: probe_private,
        ..Default::default()
    });

    let mut results = Vec::new();
    for t in targets {
        let (host, port) = docker_audit::split_host_port(t);
        match prober.probe(&host, port).await {
            Ok(r) => results.push(r),
            Err(e) => results.push(pqtrace_probe::ProbeResult {
                host,
                port,
                resolved_ip: None,
                supports_pqc: false,
                negotiated_group_id: None,
                negotiated_group_name: None,
                negotiated_version: None,
                posture: None,
                hello_retry_requested: false,
                client_hello_bytes: 0,
                server_hello_bytes: 0,
                exceeds_single_mss: false,
                cached: false,
                error: Some(e.to_string()),
            }),
        }
    }

    if let Some(ep) = endpoint.as_deref() {
        let obs: Vec<TlsSessionObservation> = results
            .iter()
            .filter(|r| r.error.is_none())
            .map(|r| {
                let posture = r.posture.unwrap_or(PqcPosture::LegacyClassical);
                TlsSessionObservation {
                    src_ip: "probe".into(),
                    src_port: 0,
                    dst_ip: r.resolved_ip.clone().unwrap_or_default(),
                    dst_port: r.port,
                    sni: r.host.clone(),
                    ech_detected: false,
                    outer_sni_only: false,
                    client_offered_groups: vec!["X25519MLKEM768".into(), "X25519".into()],
                    negotiated_group_id: r.negotiated_group_id.unwrap_or(0),
                    negotiated_group_name: r
                        .negotiated_group_name
                        .clone()
                        .unwrap_or_else(|| "Unknown".into()),
                    negotiated_version: r.negotiated_version.unwrap_or(0x0304),
                    posture,
                    client_hello_bytes: r.client_hello_bytes,
                    server_hello_bytes: r.server_hello_bytes,
                    exceeds_single_mss: r.exceeds_single_mss,
                    remote_supports_pqc: Some(r.supports_pqc),
                    verdict: compute_verdict(posture, false, Some(r.supports_pqc)),
                    container_image: Some("pqtrace-probe".into()),
                    runtime_lib: Some("pqtrace-pure-rust".into()),
                    remediation: None,
                }
            })
            .collect();
        maybe_ship_telemetry(Some(ep), cluster, node_name, &obs, &[]).await;
    }

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&results).unwrap());
        }
        _ => {
            let mut table = Table::new();
            table.set_header(vec![
                "Target",
                "Resolved IP",
                "Negotiated Group",
                "Supports PQC?",
                "CH / SH Bytes",
                "MTU >1460B",
                "Status",
            ]);
            for r in &results {
                let target_col = format!("{}:{}", r.host, r.port);
                let ip_col = r.resolved_ip.as_deref().unwrap_or("-");
                let grp_col = r.negotiated_group_name.as_deref().unwrap_or("-");
                let pqc_cell = if r.supports_pqc {
                    Cell::new("YES").fg(Color::Green)
                } else {
                    Cell::new("NO").fg(Color::Red)
                };
                let bytes_col = format!("{} / {}", r.client_hello_bytes, r.server_hello_bytes);
                let mtu_col = if r.exceeds_single_mss { "WARN" } else { "OK" };
                let status_col = r.error.as_deref().unwrap_or("OK");
                table.add_row(vec![
                    Cell::new(target_col),
                    Cell::new(ip_col),
                    Cell::new(grp_col),
                    pqc_cell,
                    Cell::new(bytes_col),
                    Cell::new(mtu_col),
                    Cell::new(status_col),
                ]);
            }
            println!("{table}");
        }
    }

    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
async fn run_scan_pcap(
    file: &PathBuf,
    format: OutputFormat,
    out: Option<PathBuf>,
    no_active_probe: bool,
    probe_private: bool,
    fail_on_downgrade: bool,
    endpoint: Option<String>,
    cluster: &str,
    node_name: &str,
) -> ExitCode {
    let bytes = match fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to read {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
    };
    let mut analysis = match analyze_pcap_bytes(&bytes) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("failed to parse pcap {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
    };

    if !no_active_probe {
        let prober = PqcWireProber::new(ProbeConfig {
            allow_private_ips: probe_private,
            ..Default::default()
        });
        for sess in &mut analysis.tls_sessions {
            if !sess.ech_detected && !matches!(sess.verdict, DowngradeVerdict::QuantumSafe) {
                if let Ok(pr) = prober.probe(&sess.sni, sess.dst_port).await {
                    sess.remote_supports_pqc = Some(pr.supports_pqc);
                    sess.verdict =
                        compute_verdict(sess.posture, sess.ech_detected, Some(pr.supports_pqc));
                    if sess.verdict == DowngradeVerdict::SilentClientDowngrade {
                        sess.remediation = Some(suggest_remediation(&RuntimeFingerprint {
                            container_image: sess.container_image.clone(),
                            runtime_lib: sess.runtime_lib.clone(),
                            openssl_version: None,
                            go_version: None,
                        }));
                    }
                }
            }
        }
    }

    maybe_ship_telemetry(
        endpoint.as_deref(),
        cluster,
        node_name,
        &analysis.tls_sessions,
        &analysis.auth_findings,
    )
    .await;

    let code = emit_output(format, out, &analysis.tls_sessions, &analysis.auth_findings);
    if code != ExitCode::SUCCESS {
        return code;
    }

    if fail_on_downgrade
        && analysis
            .tls_sessions
            .iter()
            .any(|s| s.verdict == DowngradeVerdict::SilentClientDowngrade)
    {
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
async fn run_docker_audit_cmd(
    images: Vec<String>,
    targets: Vec<String>,
    capture_image: String,
    matrix: Option<PathBuf>,
    report_md: Option<PathBuf>,
    report_json: Option<PathBuf>,
    format: OutputFormat,
    fail_on_downgrade: bool,
    endpoint: Option<String>,
    cluster: &str,
    node_name: &str,
) -> ExitCode {
    let prober = PqcWireProber::default();

    if let Some(matrix_path) = matrix {
        match docker_audit::run_matrix_benchmark(
            &matrix_path,
            &prober,
            report_md.as_deref(),
            report_json.as_deref(),
        )
        .await
        {
            Ok((rows, obs)) => {
                maybe_ship_telemetry(endpoint.as_deref(), cluster, node_name, &obs, &[]).await;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).unwrap_or_default()
                );
                if fail_on_downgrade && rows.iter().any(|r| r.verdict == "SilentClientDowngrade") {
                    return ExitCode::from(2);
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("matrix benchmark failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if images.is_empty() {
        eprintln!("provide at least one container image or --matrix <toml>");
        return ExitCode::FAILURE;
    }

    match docker_audit::run_docker_audit(&images, &targets, &capture_image, &prober).await {
        Ok(sessions) => {
            maybe_ship_telemetry(endpoint.as_deref(), cluster, node_name, &sessions, &[]).await;
            let code = emit_output(format, None, &sessions, &[]);
            if code != ExitCode::SUCCESS {
                return code;
            }
            if fail_on_downgrade
                && sessions
                    .iter()
                    .any(|s| s.verdict == DowngradeVerdict::SilentClientDowngrade)
            {
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("docker-audit error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_fix_repo(
    path: &Path,
    apply: bool,
    diff: bool,
    pr_body: Option<PathBuf>,
    format: OutputFormat,
) -> ExitCode {
    let summary = match fix_repo::scan_and_fix_repo(path, apply) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fix-repo failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(pr_path) = pr_body {
        let md = fix_repo::render_pr_body(&summary);
        if let Some(parent) = pr_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(&pr_path, md) {
            eprintln!("failed to write PR body {}: {e}", pr_path.display());
            return ExitCode::FAILURE;
        }
        eprintln!("wrote PR body to {}", pr_path.display());
    }

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        }
        _ => {
            if summary.fixes.is_empty() {
                println!(
                    "Scanned {} file(s): no quantum-downgrading base images or legacy TLS policies found.",
                    summary.files_scanned
                );
                return ExitCode::SUCCESS;
            }
            let mut table = Table::new();
            table.set_header(vec![
                "File",
                "Line",
                "Kind",
                "Current",
                "Replacement",
                "Applied",
            ]);
            for f in &summary.fixes {
                table.add_row(vec![
                    Cell::new(&f.file),
                    Cell::new(f.line),
                    Cell::new(format!("{:?}", f.kind)),
                    Cell::new(&f.current).fg(Color::Red),
                    Cell::new(&f.replacement).fg(Color::Green),
                    Cell::new(if f.applied { "YES" } else { "DRY-RUN" }),
                ]);
            }
            println!("{table}");
            if diff && !summary.unified_diff.is_empty() {
                println!("\n{}", summary.unified_diff);
            }
        }
    }

    ExitCode::SUCCESS
}

async fn run_server(host: &str, port: u16, db: &PathBuf) -> ExitCode {
    let conn = match Connection::open(db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to open SQLite DB {}: {e}", db.display());
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = init_db(&conn) {
        eprintln!("failed to initialize SQLite schema: {e}");
        return ExitCode::FAILURE;
    }

    let app = build_router(AppState {
        db: Arc::new(Mutex::new(conn)),
    });
    let listen_addr = format!("{host}:{port}");
    let listener = match TcpListener::bind(&listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {listen_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("pqtrace Control Plane & Dashboard running at http://{listen_addr}/");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_ebpf_scan(ebpf_obj: Option<PathBuf>, iface: &str) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let obj_path = ebpf_obj
            .or_else(|| std::env::var_os("PQTRACE_EBPF_OBJ").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("target/bpfel-unknown-none/release/pqtrace-ebpf"));

        if !obj_path.exists() {
            eprintln!(
                "pqtrace-ebpf ELF not found at {}. Build it via `Dockerfile.ebpf` or:\n  cargo +nightly build --release --manifest-path crates/pqtrace-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core",
                obj_path.display()
            );
            return ExitCode::from(1);
        }

        match fs::read(&obj_path) {
            Ok(bytes) => {
                println!(
                    "Loaded pqtrace-ebpf ELF ({} bytes) for interface '{iface}'. Ready to attach TC + SSL_write uprobe (requires CAP_BPF + CAP_NET_ADMIN).",
                    bytes.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("failed to read eBPF object {}: {e}", obj_path.display());
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ebpf_obj, iface);
        eprintln!(
            "Live kernel eBPF (`pqtrace scan`) requires a Linux host kernel. On Windows/macOS use:\n  pqtrace demo\n  pqtrace probe api.openai.com:443\n  pqtrace docker-audit node:20-slim\n  pqtrace scan-pcap <file.pcap>\n  pqtrace server --port 8080"
        );
        ExitCode::from(1)
    }
}

fn emit_output(
    format: OutputFormat,
    out: Option<PathBuf>,
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) -> ExitCode {
    let rendered = match format {
        OutputFormat::Table => {
            print_tables(tls_sessions, auth_findings);
            return ExitCode::SUCCESS;
        }
        OutputFormat::Json => serde_json::to_string_pretty(&serde_json::json!({
            "tls_sessions": tls_sessions,
            "auth_findings": auth_findings
        }))
        .unwrap(),
        OutputFormat::Cyclonedx => {
            serde_json::to_string_pretty(&build_cyclonedx_cbom(tls_sessions, auth_findings))
                .unwrap()
        }
        OutputFormat::Sarif => {
            serde_json::to_string_pretty(&build_sarif_report(tls_sessions, auth_findings)).unwrap()
        }
        OutputFormat::Prom => export_prometheus_metrics(tls_sessions, auth_findings),
    };

    if let Some(path) = out {
        if let Err(e) = fs::write(&path, &rendered) {
            eprintln!("failed to write {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
        eprintln!("wrote output to {}", path.display());
    } else {
        println!("{rendered}");
    }
    ExitCode::SUCCESS
}

fn print_tables(tls_sessions: &[TlsSessionObservation], auth_findings: &[AuthFinding]) {
    let mut tls_table = Table::new();
    tls_table.set_header(vec![
        "Container / Image",
        "Destination SNI",
        "Negotiated Group",
        "Remote PQC?",
        "MTU",
        "Verdict",
        "Exact Fix",
    ]);

    for s in tls_sessions {
        let img = s.container_image.as_deref().unwrap_or("host");
        let sni_label = if s.ech_detected {
            format!("{} [ECH outer]", s.sni)
        } else {
            s.sni.clone()
        };
        let remote_str = match s.remote_supports_pqc {
            Some(true) => "YES (0x11EC)",
            Some(false) => "NO",
            None => "UNPROBED",
        };
        let mtu_str = if s.exceeds_single_mss {
            format!("WARN ({}B)", s.client_hello_bytes)
        } else {
            format!("OK ({}B)", s.client_hello_bytes)
        };
        let verdict_cell = match s.verdict {
            DowngradeVerdict::QuantumSafe => Cell::new("QUANTUM_SAFE").fg(Color::Green),
            DowngradeVerdict::SilentClientDowngrade => {
                Cell::new("SILENT_CLIENT_DOWNGRADE").fg(Color::Red)
            }
            DowngradeVerdict::Priority1EccExit => Cell::new("PRIORITY1_ECC_EXIT").fg(Color::Yellow),
            DowngradeVerdict::LegacyClassical => Cell::new("LEGACY_CLASSICAL").fg(Color::Yellow),
            DowngradeVerdict::EchOuterSniOnly => Cell::new("ECH_OUTER_SNI").fg(Color::Cyan),
        };
        let fix = s.remediation.as_deref().unwrap_or("-");

        tls_table.add_row(vec![
            Cell::new(img),
            Cell::new(sni_label),
            Cell::new(&s.negotiated_group_name),
            Cell::new(remote_str),
            Cell::new(mtu_str),
            verdict_cell,
            Cell::new(fix),
        ]);
    }
    println!("{tls_table}");

    if !auth_findings.is_empty() {
        println!("\nApplication-Layer Auth & Webhook Findings (Zero-PII):");
        let mut auth_table = Table::new();
        auth_table.set_header(vec![
            "Protocol",
            "Host",
            "Kind",
            "Algorithm",
            "Posture",
            "Notes",
        ]);
        for a in auth_findings {
            let posture_cell = match a.posture {
                pqtrace_core::http_auth::AuthPosture::QuantumSafe => {
                    Cell::new("QUANTUM_SAFE").fg(Color::Green)
                }
                pqtrace_core::http_auth::AuthPosture::SafeSymmetric => {
                    Cell::new("SAFE_SYMMETRIC").fg(Color::Cyan)
                }
                pqtrace_core::http_auth::AuthPosture::QuantumVulnerable => {
                    Cell::new("QUANTUM_VULNERABLE").fg(Color::Red)
                }
                pqtrace_core::http_auth::AuthPosture::Unknown => Cell::new("UNKNOWN"),
            };
            auth_table.add_row(vec![
                Cell::new(&a.protocol),
                Cell::new(a.host.as_deref().unwrap_or("-")),
                Cell::new(format!("{:?}", a.kind)),
                Cell::new(&a.algorithm),
                posture_cell,
                Cell::new(&a.note),
            ]);
        }
        println!("{auth_table}");
    }
}
