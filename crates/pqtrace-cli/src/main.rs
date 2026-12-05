mod docker_audit;
mod fix_repo;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod linux_attr;
mod telemetry;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::{Cell, Color, Table};
use pqtrace_cbom::{
    build_cyclonedx_cbom, build_sarif_report, export_prometheus_metrics, sign_cyclonedx_cbom,
    verify_cbom_json, CbomKeyPair, CbomSigningAlg,
};
use pqtrace_core::http_auth::AuthFinding;
use pqtrace_core::pcap::{analyze_pcap_bytes, TlsSessionObservation};
use pqtrace_core::pqc::{compute_verdict, DowngradeVerdict, PqcPosture};
use pqtrace_core::remediation::{suggest_remediation, RuntimeFingerprint};
use pqtrace_probe::{PqcWireProber, ProbeConfig};
use pqtrace_server::{build_router, open_store, AppState};
use tokio::net::TcpListener;

/// Embedded synthetic `.pcap` fixture powering zero-setup offline `pqtrace demo`.
const DEMO_PCAP: &[u8] = include_bytes!("../fixtures/demo_capture.pcap");

#[cfg(all(target_os = "linux", feature = "embed-ebpf"))]
const EMBEDDED_EBPF_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pqtrace-ebpf.elf"));

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Cyclonedx,
    Sarif,
    Prom,
}

#[derive(Clone, Copy, ValueEnum)]
enum SignAlgArg {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "es384")]
    Es384,
}

impl From<SignAlgArg> for CbomSigningAlg {
    fn from(val: SignAlgArg) -> Self {
        match val {
            SignAlgArg::MlDsa65 => CbomSigningAlg::MlDsa65,
            SignAlgArg::Es384 => CbomSigningAlg::Es384,
        }
    }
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
        #[arg(long, env = "PQTRACE_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "PQTRACE_CLUSTER", default_value = "demo-cluster")]
        cluster: String,
        #[arg(long, env = "PQTRACE_NAMESPACE")]
        namespace: Option<String>,
        #[arg(long, env = "PQTRACE_NODE_NAME", default_value = "pqtrace-demo")]
        node_name: String,
        #[arg(long)]
        sign_cbom: bool,
        #[arg(long, value_enum, default_value_t = SignAlgArg::MlDsa65)]
        sign_alg: SignAlgArg,
        /// Optional PEM (P-384 PKCS#8/SEC1) or JWK (`AKP`/`EC`) private key path for CBOM signing
        #[arg(long, env = "PQTRACE_SIGN_KEY")]
        sign_key: Option<PathBuf>,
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
        #[arg(long, env = "PQTRACE_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "PQTRACE_CLUSTER", default_value = "local")]
        cluster: String,
        #[arg(long, env = "PQTRACE_NAMESPACE")]
        namespace: Option<String>,
        #[arg(long, env = "PQTRACE_NODE_NAME", default_value = "pqtrace-probe")]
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
        #[arg(long, env = "PQTRACE_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "PQTRACE_CLUSTER", default_value = "local")]
        cluster: String,
        #[arg(long, env = "PQTRACE_NAMESPACE")]
        namespace: Option<String>,
        #[arg(long, env = "PQTRACE_NODE_NAME", default_value = "pqtrace-pcap")]
        node_name: String,
        #[arg(long)]
        sign_cbom: bool,
        #[arg(long, value_enum, default_value_t = SignAlgArg::MlDsa65)]
        sign_alg: SignAlgArg,
        /// Optional PEM (P-384 PKCS#8/SEC1) or JWK (`AKP`/`EC`) private key path for CBOM signing
        #[arg(long, env = "PQTRACE_SIGN_KEY")]
        sign_key: Option<PathBuf>,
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
        out: Option<PathBuf>,
        #[arg(long)]
        fail_on_downgrade: bool,
        #[arg(long, env = "PQTRACE_ENDPOINT")]
        endpoint: Option<String>,
        #[arg(long, env = "PQTRACE_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "PQTRACE_CLUSTER", default_value = "docker-audit")]
        cluster: String,
        #[arg(long, env = "PQTRACE_NAMESPACE")]
        namespace: Option<String>,
        #[arg(long, env = "PQTRACE_NODE_NAME", default_value = "docker-desktop")]
        node_name: String,
        #[arg(long)]
        sign_cbom: bool,
        #[arg(long, value_enum, default_value_t = SignAlgArg::MlDsa65)]
        sign_alg: SignAlgArg,
        /// Optional PEM (P-384 PKCS#8/SEC1) or JWK (`AKP`/`EC`) private key path for CBOM signing
        #[arg(long, env = "PQTRACE_SIGN_KEY")]
        sign_key: Option<PathBuf>,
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
        /// Create branch `pqtrace/pqc-remediation-<ts>`, commit fixes, push, and open a GitHub PR
        #[arg(long)]
        create_pr: bool,
        /// GitHub `owner/repo` slug override when opening a PR (auto-detected from origin remote)
        #[arg(long)]
        repo: Option<String>,
        /// Target base branch for `--create-pr` (defaults to origin HEAD / main)
        #[arg(long)]
        base_branch: Option<String>,
        #[arg(long, env = "GITHUB_TOKEN")]
        github_token: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
    /// Run the Control Plane telemetry collector and embedded web dashboard
    Server {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// SQLite path (`pqtrace.db`, `sqlite://...`) or PostgreSQL URI (`postgres://...`)
        #[arg(long, env = "PQTRACE_DB", default_value = "pqtrace.db")]
        db: String,
        /// Optional Bearer API key protecting /v1/telemetry, /v1/findings, and /v1/cbom
        #[arg(long, env = "PQTRACE_API_KEY")]
        api_key: Option<String>,
        /// Optional Slack / generic JSON webhook URL alerted on new SilentClientDowngrade pairs
        #[arg(long, env = "PQTRACE_WEBHOOK_URL")]
        webhook_url: Option<String>,
    },
    /// Attach Linux Aya eBPF daemon (TC + SSL_write uprobe) for live node observability
    Scan {
        /// Optional path to compiled pqtrace-ebpf ELF object (defaults to embedded ELF when built with embed-ebpf)
        #[arg(long, env = "PQTRACE_EBPF_OBJ")]
        ebpf_obj: Option<PathBuf>,
        /// Network interface to attach TC classifier on (Linux)
        #[arg(long, default_value = "eth0")]
        iface: String,
        #[arg(long, env = "PQTRACE_ENDPOINT")]
        endpoint: Option<String>,
        #[arg(long, env = "PQTRACE_API_KEY")]
        api_key: Option<String>,
        #[arg(long, env = "PQTRACE_CLUSTER", default_value = "production")]
        cluster: String,
        #[arg(long, env = "PQTRACE_NAMESPACE")]
        namespace: Option<String>,
        #[arg(long, env = "PQTRACE_NODE_NAME", default_value = "pqtrace-node")]
        node_name: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Cyclonedx)]
        format: OutputFormat,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign_cbom: bool,
        #[arg(long, value_enum, default_value_t = SignAlgArg::MlDsa65)]
        sign_alg: SignAlgArg,
        /// Optional PEM (P-384 PKCS#8/SEC1) or JWK (`AKP`/`EC`) private key path for CBOM signing
        #[arg(long, env = "PQTRACE_SIGN_KEY")]
        sign_key: Option<PathBuf>,
        /// Optional finite capture window in seconds (0 = run continuously until SIGINT/SIGTERM)
        #[arg(long, default_value_t = 0)]
        duration_secs: u64,
    },
    /// Verify a cryptographically signed CycloneDX 1.6 CBOM JSON document offline
    VerifyCbom {
        /// Path to signed CycloneDX 1.6 CBOM JSON file
        file: PathBuf,
        #[arg(long)]
        json: bool,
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
            api_key,
            cluster,
            namespace,
            node_name,
            sign_cbom,
            sign_alg,
            sign_key,
        } => {
            run_demo(
                format,
                out,
                endpoint,
                api_key,
                &cluster,
                namespace.as_deref(),
                &node_name,
                sign_cbom,
                sign_alg.into(),
                sign_key.as_deref(),
            )
            .await
        }
        Commands::Probe {
            targets,
            timeout_ms,
            probe_private,
            format,
            endpoint,
            api_key,
            cluster,
            namespace,
            node_name,
        } => {
            run_probe(
                &targets,
                timeout_ms,
                probe_private,
                format,
                endpoint,
                api_key,
                &cluster,
                namespace.as_deref(),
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
            api_key,
            cluster,
            namespace,
            node_name,
            sign_cbom,
            sign_alg,
            sign_key,
        } => {
            run_scan_pcap(
                &file,
                format,
                out,
                no_active_probe,
                probe_private,
                fail_on_downgrade,
                endpoint,
                api_key,
                &cluster,
                namespace.as_deref(),
                &node_name,
                sign_cbom,
                sign_alg.into(),
                sign_key.as_deref(),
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
            out,
            fail_on_downgrade,
            endpoint,
            api_key,
            cluster,
            namespace,
            node_name,
            sign_cbom,
            sign_alg,
            sign_key,
        } => {
            run_docker_audit_cmd(
                images,
                target,
                capture_image,
                matrix,
                report_md,
                report_json,
                format,
                out,
                fail_on_downgrade,
                endpoint,
                api_key,
                &cluster,
                namespace.as_deref(),
                &node_name,
                sign_cbom,
                sign_alg.into(),
                sign_key.as_deref(),
            )
            .await
        }
        Commands::FixRepo {
            path,
            apply,
            diff,
            pr_body,
            create_pr,
            repo,
            base_branch,
            github_token,
            format,
        } => {
            run_fix_repo(
                &path,
                apply,
                diff,
                pr_body,
                create_pr,
                repo.as_deref(),
                base_branch.as_deref(),
                github_token.as_deref(),
                format,
            )
            .await
        }
        Commands::Server {
            host,
            port,
            db,
            api_key,
            webhook_url,
        } => run_server(&host, port, &db, api_key, webhook_url).await,
        Commands::Scan {
            ebpf_obj,
            iface,
            endpoint,
            api_key,
            cluster,
            namespace,
            node_name,
            format,
            out,
            sign_cbom,
            sign_alg,
            sign_key,
            duration_secs,
        } => {
            run_ebpf_scan(
                ebpf_obj,
                &iface,
                endpoint,
                api_key,
                &cluster,
                namespace.as_deref(),
                &node_name,
                format,
                out,
                sign_cbom,
                sign_alg.into(),
                sign_key.as_deref(),
                duration_secs,
            )
            .await
        }
        Commands::VerifyCbom { file, json } => run_verify_cbom(&file, json),
    }
}

#[allow(clippy::too_many_arguments)]
async fn maybe_ship_telemetry(
    endpoint: Option<&str>,
    api_key: Option<&str>,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) {
    if let Some(ep) = endpoint {
        match telemetry::post_telemetry(
            ep,
            cluster,
            namespace,
            node_name,
            api_key,
            tls_sessions,
            auth_findings,
        )
        .await
        {
            Ok(()) => eprintln!(
                "shipped {} TLS + {} auth findings to {ep}",
                tls_sessions.len(),
                auth_findings.len()
            ),
            Err(e) => eprintln!("warning: telemetry upload to {ep} failed: {e}"),
        }
    }
}

fn attach_scope_metadata(
    tls_sessions: &mut [TlsSessionObservation],
    auth_findings: &mut [AuthFinding],
    cluster: &str,
    namespace: Option<&str>,
) {
    for s in tls_sessions {
        if s.cluster.is_none() {
            s.cluster = Some(cluster.to_string());
        }
        if s.namespace.is_none() {
            s.namespace = namespace.map(str::to_string);
        }
    }
    for a in auth_findings {
        if a.cluster.is_none() {
            a.cluster = Some(cluster.to_string());
        }
        if a.namespace.is_none() {
            a.namespace = namespace.map(str::to_string);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_demo(
    format: OutputFormat,
    out: Option<PathBuf>,
    endpoint: Option<String>,
    api_key: Option<String>,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    sign_cbom: bool,
    sign_alg: CbomSigningAlg,
    sign_key: Option<&Path>,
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

    attach_scope_metadata(
        &mut analysis.tls_sessions,
        &mut analysis.auth_findings,
        cluster,
        namespace,
    );

    maybe_ship_telemetry(
        endpoint.as_deref(),
        api_key.as_deref(),
        cluster,
        namespace,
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

    emit_output(
        format,
        out,
        &analysis.tls_sessions,
        &analysis.auth_findings,
        sign_cbom,
        sign_alg,
        sign_key,
    )
}

#[allow(clippy::too_many_arguments)]
async fn run_probe(
    targets: &[String],
    timeout_ms: u64,
    probe_private: bool,
    format: OutputFormat,
    endpoint: Option<String>,
    api_key: Option<String>,
    cluster: &str,
    namespace: Option<&str>,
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
                    cluster: Some(cluster.to_string()),
                    namespace: namespace.map(str::to_string),
                    pod_name: None,
                    container_id: None,
                }
            })
            .collect();
        maybe_ship_telemetry(
            Some(ep),
            api_key.as_deref(),
            cluster,
            namespace,
            node_name,
            &obs,
            &[],
        )
        .await;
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
    api_key: Option<String>,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    sign_cbom: bool,
    sign_alg: CbomSigningAlg,
    sign_key: Option<&Path>,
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

    attach_scope_metadata(
        &mut analysis.tls_sessions,
        &mut analysis.auth_findings,
        cluster,
        namespace,
    );

    maybe_ship_telemetry(
        endpoint.as_deref(),
        api_key.as_deref(),
        cluster,
        namespace,
        node_name,
        &analysis.tls_sessions,
        &analysis.auth_findings,
    )
    .await;

    let code = emit_output(
        format,
        out,
        &analysis.tls_sessions,
        &analysis.auth_findings,
        sign_cbom,
        sign_alg,
        sign_key,
    );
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
    out: Option<PathBuf>,
    fail_on_downgrade: bool,
    endpoint: Option<String>,
    api_key: Option<String>,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    sign_cbom: bool,
    sign_alg: CbomSigningAlg,
    sign_key: Option<&Path>,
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
            Ok((rows, mut obs)) => {
                attach_scope_metadata(&mut obs, &mut [], cluster, namespace);
                maybe_ship_telemetry(
                    endpoint.as_deref(),
                    api_key.as_deref(),
                    cluster,
                    namespace,
                    node_name,
                    &obs,
                    &[],
                )
                .await;
                if matches!(
                    format,
                    OutputFormat::Cyclonedx | OutputFormat::Sarif | OutputFormat::Prom
                ) {
                    let code = emit_output(format, out, &obs, &[], sign_cbom, sign_alg, sign_key);
                    if code != ExitCode::SUCCESS {
                        return code;
                    }
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rows).unwrap_or_default()
                    );
                }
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
        Ok(mut sessions) => {
            attach_scope_metadata(&mut sessions, &mut [], cluster, namespace);
            maybe_ship_telemetry(
                endpoint.as_deref(),
                api_key.as_deref(),
                cluster,
                namespace,
                node_name,
                &sessions,
                &[],
            )
            .await;
            let code = emit_output(format, out, &sessions, &[], sign_cbom, sign_alg, sign_key);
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

#[allow(clippy::too_many_arguments)]
async fn run_fix_repo(
    path: &Path,
    apply: bool,
    diff: bool,
    pr_body: Option<PathBuf>,
    create_pr: bool,
    repo: Option<&str>,
    base_branch: Option<&str>,
    github_token: Option<&str>,
    format: OutputFormat,
) -> ExitCode {
    let effective_apply = apply || create_pr;
    let summary = match fix_repo::scan_and_fix_repo(path, effective_apply) {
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

    if create_pr && !summary.fixes.is_empty() {
        match fix_repo::create_remediation_pr(path, &summary, repo, base_branch, github_token).await
        {
            Ok(info) => {
                eprintln!(
                    "created remediation PR on {} ({} -> {}): {}",
                    info.repo, info.branch, info.base_branch, info.pr_url
                );
            }
            Err(e) => {
                eprintln!("failed to create remediation PR: {e}");
                return ExitCode::FAILURE;
            }
        }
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

async fn run_server(
    host: &str,
    port: u16,
    db: &str,
    api_key: Option<String>,
    webhook_url: Option<String>,
) -> ExitCode {
    let store = match open_store(db).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to initialize database ({db}): {e}");
            return ExitCode::FAILURE;
        }
    };
    let state = match AppState::initialize_with_store(store, api_key, webhook_url).await {
        Ok(st) => st,
        Err(e) => {
            eprintln!("failed to initialize server state: {e}");
            return ExitCode::FAILURE;
        }
    };

    let app = build_router(state);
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

fn run_verify_cbom(file: &Path, json_out: bool) -> ExitCode {
    let raw = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {}: {e}", file.display());
            return ExitCode::FAILURE;
        }
    };

    match verify_cbom_json(&raw) {
        Ok(report) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "VERIFIED CycloneDX {} CBOM ({}):\n  algorithm : {}\n  keyId     : {}\n  sha256    : {}\n  assets    : {}",
                    report.spec_version,
                    report.serial_number,
                    report.algorithm,
                    report.key_id,
                    report.digest,
                    report.components_count
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": false,
                        "error": e.to_string(),
                    }))
                    .unwrap()
                );
            } else {
                eprintln!("CBOM verification FAILED for {}: {e}", file.display());
            }
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ebpf_scan(
    ebpf_obj: Option<PathBuf>,
    iface: &str,
    endpoint: Option<String>,
    api_key: Option<String>,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    format: OutputFormat,
    out: Option<PathBuf>,
    sign_cbom: bool,
    sign_alg: CbomSigningAlg,
    sign_key: Option<&Path>,
    duration_secs: u64,
) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        run_linux_ebpf_scan(
            ebpf_obj,
            iface,
            endpoint,
            api_key,
            cluster,
            namespace,
            node_name,
            format,
            out,
            sign_cbom,
            sign_alg,
            sign_key,
            duration_secs,
        )
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            ebpf_obj,
            iface,
            endpoint,
            api_key,
            cluster,
            namespace,
            node_name,
            format,
            out,
            sign_cbom,
            sign_alg,
            sign_key,
            duration_secs,
        );
        eprintln!(
            "Live kernel eBPF (`pqtrace scan`) requires a Linux host kernel. On Windows/macOS use:\n  pqtrace demo\n  pqtrace probe api.openai.com:443\n  pqtrace docker-audit node:20-slim\n  pqtrace scan-pcap <file.pcap>\n  pqtrace server --port 8080"
        );
        ExitCode::from(1)
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_linux_ebpf_scan(
    ebpf_obj: Option<PathBuf>,
    iface: &str,
    endpoint: Option<String>,
    api_key: Option<String>,
    cluster: &str,
    namespace: Option<&str>,
    node_name: &str,
    format: OutputFormat,
    out: Option<PathBuf>,
    sign_cbom: bool,
    sign_alg: CbomSigningAlg,
    sign_key: Option<&Path>,
    duration_secs: u64,
) -> ExitCode {
    use std::time::{Duration, Instant};

    use aya::maps::RingBuf;
    use aya::programs::{tc, SchedClassifier, TcAttachType};
    use aya::Ebpf;
    use pqtrace_core::http_auth::inspect_http_payload;
    use pqtrace_core::pqc::{classify_named_group, named_group_name};
    use pqtrace_core::reassembly::{FlowKey, TcpHandshakeReassembler, TcpSegment};
    use pqtrace_core::tls::{parse_tls_records_from_stream, ParsedHandshake};
    use pqtrace_ebpf_common::{SslHeaderChunkEvent, WireTlsChunkEvent};

    let owned_bytes: Vec<u8>;
    let elf_bytes: &[u8] = if let Some(path) = ebpf_obj {
        match fs::read(&path) {
            Ok(b) => {
                owned_bytes = b;
                &owned_bytes
            }
            Err(e) => {
                eprintln!("failed to read eBPF object {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
    } else {
        #[cfg(feature = "embed-ebpf")]
        {
            EMBEDDED_EBPF_ELF
        }
        #[cfg(not(feature = "embed-ebpf"))]
        {
            let candidates = [
                PathBuf::from("target/bpfel-unknown-none/release/pqtrace-ebpf"),
                PathBuf::from("/opt/pqtrace/pqtrace-ebpf"),
            ];
            let Some(found) = candidates.into_iter().find(|p| p.exists()) else {
                eprintln!(
                    "pqtrace-ebpf ELF not found. Build with `--features embed-ebpf`, pass `--ebpf-obj <path>`, or compile via `Dockerfile.ebpf`."
                );
                return ExitCode::FAILURE;
            };
            match fs::read(&found) {
                Ok(b) => {
                    owned_bytes = b;
                    &owned_bytes
                }
                Err(e) => {
                    eprintln!("failed to read eBPF object {}: {e}", found.display());
                    return ExitCode::FAILURE;
                }
            }
        }
    };

    let mut bpf = match Ebpf::load(elf_bytes) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "failed to load Aya eBPF ELF ({} bytes): {e}",
                elf_bytes.len()
            );
            return ExitCode::FAILURE;
        }
    };

    let _ = tc::qdisc_add_clsact(iface);
    let tc_prog: &mut SchedClassifier = match bpf
        .program_mut("pqtrace_tc_tls")
        .and_then(|p| p.try_into().ok())
    {
        Some(p) => p,
        None => {
            eprintln!("missing `pqtrace_tc_tls` program in eBPF ELF");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = tc_prog.load() {
        eprintln!("failed to load `pqtrace_tc_tls` into kernel: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = tc_prog.attach(iface, TcAttachType::Egress) {
        eprintln!("failed to attach TC egress on '{iface}': {e}");
        return ExitCode::FAILURE;
    }
    let _ = tc_prog.attach(iface, TcAttachType::Ingress);

    let mut ring_buf = match bpf
        .map_mut("EVENTS")
        .ok_or_else(|| "missing EVENTS ringbuf map".to_string())
        .and_then(|m| RingBuf::try_from(m).map_err(|e| e.to_string()))
    {
        Ok(rb) => rb,
        Err(e) => {
            eprintln!("failed to open eBPF EVENTS ringbuf: {e}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "pqtrace eBPF attached on '{iface}' (ELF {} bytes); streaming live TLS + process attribution...",
        elf_bytes.len()
    );

    let prober = PqcWireProber::default();
    let mut reassembler = TcpHandshakeReassembler::default();
    let mut pending_ch: HashMap<FlowKey, (pqtrace_core::tls::ClientHelloInfo, u32, u64)> =
        HashMap::new();
    let mut observed_tls: Vec<TlsSessionObservation> = Vec::new();
    let mut observed_auth: Vec<AuthFinding> = Vec::new();
    let started = Instant::now();
    let mut last_flush = Instant::now();

    loop {
        while let Some(item) = ring_buf.next() {
            if item.len() == std::mem::size_of::<WireTlsChunkEvent>() {
                // SAFETY: length matches #[repr(C)] WireTlsChunkEvent; unaligned read handles ringbuf alignment.
                let ev: WireTlsChunkEvent =
                    unsafe { std::ptr::read_unaligned(item.as_ptr() as *const WireTlsChunkEvent) };
                let pid = (ev.pid_tgid >> 32) as u32;
                let src_ip = tuple_ip_to_addr(&ev.flow.src_ip, ev.flow.ip_version);
                let dst_ip = tuple_ip_to_addr(&ev.flow.dst_ip, ev.flow.ip_version);
                let flow = FlowKey {
                    src_ip,
                    src_port: ev.flow.src_port,
                    dst_ip,
                    dst_port: ev.flow.dst_port,
                };
                let plen = (ev.payload_len as usize).min(ev.payload.len());
                let stream = reassembler.push_segment(TcpSegment {
                    flow,
                    seq: ev.tcp_seq,
                    flags: ev.tcp_flags,
                    payload: &ev.payload[..plen],
                });
                if !stream.is_empty() {
                    let outcome = parse_tls_records_from_stream(stream);
                    if outcome.consumed > 0 {
                        for msg in outcome.messages {
                            match msg {
                                ParsedHandshake::ClientHello(ch) => {
                                    pending_ch.insert(flow, (ch, pid, ev.cgroup_id));
                                }
                                ParsedHandshake::ServerHello(sh) if !sh.is_hello_retry_request => {
                                    let rev = flow.reverse();
                                    if let Some((ch, c_pid, c_cg)) = pending_ch.remove(&rev) {
                                        let attr =
                                            linux_attr::linux_live::resolve_pid_cgroup(c_pid, c_cg)
                                                .await;
                                        let group_id = sh.selected_group.unwrap_or(0);
                                        let posture = classify_named_group(group_id);
                                        let sni = ch.sni.unwrap_or_else(|| rev.dst_ip.to_string());
                                        let remote_pqc = if !ch.ech_detected
                                            && !matches!(
                                                posture,
                                                PqcPosture::HybridPostQuantum
                                                    | PqcPosture::PurePostQuantum
                                            ) {
                                            prober
                                                .probe(&sni, rev.dst_port)
                                                .await
                                                .ok()
                                                .map(|r| r.supports_pqc)
                                        } else {
                                            None
                                        };
                                        let verdict =
                                            compute_verdict(posture, ch.ech_detected, remote_pqc);
                                        let remediation =
                                            if verdict == DowngradeVerdict::SilentClientDowngrade {
                                                Some(suggest_remediation(
                                                    &attr.to_runtime_fingerprint(),
                                                ))
                                            } else {
                                                None
                                            };
                                        observed_tls.push(TlsSessionObservation {
                                            src_ip: rev.src_ip.to_string(),
                                            src_port: rev.src_port,
                                            dst_ip: rev.dst_ip.to_string(),
                                            dst_port: rev.dst_port,
                                            sni,
                                            ech_detected: ch.ech_detected,
                                            outer_sni_only: ch.outer_sni_only,
                                            client_offered_groups: ch
                                                .supported_groups
                                                .iter()
                                                .map(|g| named_group_name(*g).to_string())
                                                .collect(),
                                            negotiated_group_id: group_id,
                                            negotiated_group_name: named_group_name(group_id)
                                                .to_string(),
                                            negotiated_version: sh.negotiated_version,
                                            posture,
                                            client_hello_bytes: ch.record_bytes,
                                            server_hello_bytes: sh.record_bytes,
                                            exceeds_single_mss: ch.exceeds_single_mss
                                                || sh.record_bytes
                                                    > pqtrace_core::pqc::STANDARD_TCP_MSS,
                                            remote_supports_pqc: remote_pqc,
                                            verdict,
                                            container_image: attr.container_image,
                                            runtime_lib: attr.runtime_lib,
                                            remediation,
                                            cluster: Some(cluster.to_string()),
                                            namespace: attr
                                                .namespace
                                                .or_else(|| namespace.map(str::to_string)),
                                            pod_name: attr.pod_name,
                                            container_id: attr.container_id,
                                        });
                                    }
                                }
                                _ => {}
                            }
                        }
                        reassembler.consume(&flow, outcome.consumed);
                    }
                }
            } else if item.len() == std::mem::size_of::<SslHeaderChunkEvent>() {
                // SAFETY: length matches #[repr(C)] SslHeaderChunkEvent.
                let ev: SslHeaderChunkEvent = unsafe {
                    std::ptr::read_unaligned(item.as_ptr() as *const SslHeaderChunkEvent)
                };
                let pid = (ev.pid_tgid >> 32) as u32;
                let hlen = (ev.header_len as usize).min(ev.header_bytes.len());
                let mut findings = inspect_http_payload(&ev.header_bytes[..hlen]);
                if !findings.is_empty() {
                    let attr = linux_attr::linux_live::resolve_pid_cgroup(pid, ev.cgroup_id).await;
                    let ns = attr.namespace.or_else(|| namespace.map(str::to_string));
                    for f in &mut findings {
                        f.cluster = Some(cluster.to_string());
                        f.namespace = ns.clone();
                    }
                    observed_auth.append(&mut findings);
                }
            }
        }

        if last_flush.elapsed() >= Duration::from_secs(10)
            && (!observed_tls.is_empty() || !observed_auth.is_empty())
        {
            maybe_ship_telemetry(
                endpoint.as_deref(),
                api_key.as_deref(),
                cluster,
                namespace,
                node_name,
                &observed_tls,
                &observed_auth,
            )
            .await;
            if out.is_some() {
                let _ = emit_output(
                    format,
                    out.clone(),
                    &observed_tls,
                    &observed_auth,
                    sign_cbom,
                    sign_alg,
                    sign_key,
                );
            }
            observed_tls.clear();
            observed_auth.clear();
            last_flush = Instant::now();
        }

        if duration_secs > 0 && started.elapsed() >= Duration::from_secs(duration_secs) {
            break;
        }
        if tokio::signal::ctrl_c().now_or_never_shim() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    if !observed_tls.is_empty() || !observed_auth.is_empty() {
        maybe_ship_telemetry(
            endpoint.as_deref(),
            api_key.as_deref(),
            cluster,
            namespace,
            node_name,
            &observed_tls,
            &observed_auth,
        )
        .await;
        return emit_output(
            format,
            out,
            &observed_tls,
            &observed_auth,
            sign_cbom,
            sign_alg,
            sign_key,
        );
    }

    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn tuple_ip_to_addr(raw: &[u8; 16], ip_version: u8) -> std::net::IpAddr {
    if ip_version == 6 {
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(*raw))
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    }
}

#[cfg(target_os = "linux")]
trait NowOrNeverShim {
    fn now_or_never_shim(self) -> bool;
}

#[cfg(target_os = "linux")]
impl<F: std::future::Future> NowOrNeverShim for F {
    fn now_or_never_shim(self) -> bool {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone_noop(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_noop, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut pinned = std::pin::pin!(self);
        matches!(pinned.as_mut().poll(&mut cx), Poll::Ready(_))
    }
}

fn emit_output(
    format: OutputFormat,
    out: Option<PathBuf>,
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
    sign_cbom: bool,
    sign_alg: CbomSigningAlg,
    sign_key: Option<&Path>,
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
            let mut bom = build_cyclonedx_cbom(tls_sessions, auth_findings);
            if sign_cbom || sign_key.is_some() {
                let kp = match sign_key {
                    Some(path) => match CbomKeyPair::from_file(path) {
                        Ok(k) => k,
                        Err(e) => {
                            eprintln!("failed to load signing key {}: {e}", path.display());
                            return ExitCode::FAILURE;
                        }
                    },
                    None => match CbomKeyPair::generate(sign_alg) {
                        Ok(k) => k,
                        Err(e) => {
                            eprintln!(
                                "failed to generate {} CBOM signing key: {e}",
                                sign_alg.as_str()
                            );
                            return ExitCode::FAILURE;
                        }
                    },
                };
                match sign_cyclonedx_cbom(&mut bom, &kp) {
                    Ok(sig) => {
                        eprintln!(
                            "signed CycloneDX 1.6 CBOM ({}, keyId={})",
                            sig.algorithm, sig.key_id
                        );
                    }
                    Err(e) => {
                        eprintln!("failed to sign CBOM: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            serde_json::to_string_pretty(&bom).unwrap()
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
