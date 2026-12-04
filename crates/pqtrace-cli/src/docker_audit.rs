use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use pqtrace_core::pcap::{analyze_pcap_bytes, TlsSessionObservation};
use pqtrace_core::pqc::{compute_verdict, DowngradeVerdict};
use pqtrace_core::remediation::{suggest_remediation, RuntimeFingerprint};
use pqtrace_probe::PqcWireProber;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use uuid::Uuid;

const PULL_TIMEOUT: Duration = Duration::from_secs(180);
const EXEC_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Deserialize)]
pub struct BenchmarkMatrix {
    pub images: Vec<String>,
    pub targets: Vec<MatrixTarget>,
    #[serde(default = "default_capture_image")]
    pub capture_image: String,
}

fn default_capture_image() -> String {
    "alpine:3.20".to_string()
}

#[derive(Debug, Deserialize)]
pub struct MatrixTarget {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

fn default_port() -> u16 {
    443
}

#[derive(Debug, Clone, Serialize)]
pub struct MatrixRow {
    pub image: String,
    pub target: String,
    pub negotiated_group: String,
    pub remote_supports_pqc: bool,
    pub verdict: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn run_docker_audit(
    images: &[String],
    targets: &[String],
    capture_image: &str,
    prober: &PqcWireProber,
) -> Result<Vec<TlsSessionObservation>, String> {
    let parsed_targets: Vec<MatrixTarget> = targets
        .iter()
        .map(|t| {
            let (host, port) = split_host_port(t);
            MatrixTarget { host, port }
        })
        .collect();

    pull_image_with_timeout(capture_image).await?;
    let remote_map = preprobe_targets(&parsed_targets, prober).await;

    let mut all_obs = Vec::new();
    for image in images {
        pull_image_with_timeout(image).await?;
        let obs =
            audit_image_against_targets(image, &parsed_targets, capture_image, &remote_map).await?;
        all_obs.extend(obs);
    }

    Ok(all_obs)
}

pub async fn run_matrix_benchmark(
    matrix_path: &Path,
    prober: &PqcWireProber,
    out_md: Option<&Path>,
    out_json: Option<&Path>,
) -> Result<(Vec<MatrixRow>, Vec<TlsSessionObservation>), String> {
    let raw = fs::read_to_string(matrix_path)
        .map_err(|e| format!("failed to read matrix {}: {e}", matrix_path.display()))?;
    let matrix: BenchmarkMatrix =
        toml::from_str(&raw).map_err(|e| format!("invalid matrix TOML: {e}"))?;

    // Deduplicate images while preserving matrix order
    let mut seen_images = HashSet::new();
    let unique_images: Vec<String> = matrix
        .images
        .iter()
        .filter(|img| seen_images.insert((*img).clone()))
        .cloned()
        .collect();

    eprintln!(
        "Preparing capture sidecar '{}' and pre-probing {} unique targets...",
        matrix.capture_image,
        matrix.targets.len()
    );
    pull_image_with_timeout(&matrix.capture_image).await?;
    let remote_map = preprobe_targets(&matrix.targets, prober).await;

    let total_images = unique_images.len();
    let mut rows = Vec::new();
    let mut all_obs = Vec::new();

    for (idx, image) in unique_images.iter().enumerate() {
        eprintln!(
            "[{}/{}] pulling and auditing image `{}` across {} targets...",
            idx + 1,
            total_images,
            image,
            matrix.targets.len()
        );

        if let Err(pull_err) = pull_image_with_timeout(image).await {
            eprintln!("  warning: pull failed for `{image}`: {pull_err}");
            for t in &matrix.targets {
                rows.push(MatrixRow {
                    image: image.clone(),
                    target: format!("{}:{}", t.host, t.port),
                    negotiated_group: "-".into(),
                    remote_supports_pqc: remote_map
                        .get(&(t.host.to_ascii_lowercase(), t.port))
                        .copied()
                        .flatten()
                        .unwrap_or(false),
                    verdict: "PULL_FAILED".into(),
                    remediation: String::new(),
                    error: Some(pull_err.clone()),
                });
            }
            flush_reports(&rows, out_json, out_md)?;
            continue;
        }

        match audit_image_against_targets(
            image,
            &matrix.targets,
            &matrix.capture_image,
            &remote_map,
        )
        .await
        {
            Ok(obs_list) => {
                // Match each target to its captured SNI session
                for t in &matrix.targets {
                    let remote_pqc = remote_map
                        .get(&(t.host.to_ascii_lowercase(), t.port))
                        .copied()
                        .flatten()
                        .unwrap_or(false);

                    let matched = obs_list
                        .iter()
                        .find(|o| o.sni.eq_ignore_ascii_case(&t.host) && o.dst_port == t.port);

                    if let Some(obs) = matched {
                        rows.push(MatrixRow {
                            image: image.clone(),
                            target: format!("{}:{}", t.host, t.port),
                            negotiated_group: obs.negotiated_group_name.clone(),
                            remote_supports_pqc: obs.remote_supports_pqc.unwrap_or(remote_pqc),
                            verdict: format!("{:?}", obs.verdict),
                            remediation: obs.remediation.clone().unwrap_or_default(),
                            error: None,
                        });
                    } else {
                        rows.push(MatrixRow {
                            image: image.clone(),
                            target: format!("{}:{}", t.host, t.port),
                            negotiated_group: "-".into(),
                            remote_supports_pqc: remote_pqc,
                            verdict: "NO_TLS_CAPTURED".into(),
                            remediation: String::new(),
                            error: Some(
                                "target handshake not captured (DNS/TLS client error or timeout)"
                                    .into(),
                            ),
                        });
                    }
                }
                all_obs.extend(obs_list);
            }
            Err(err) => {
                eprintln!("  warning: audit failed for `{image}`: {err}");
                for t in &matrix.targets {
                    rows.push(MatrixRow {
                        image: image.clone(),
                        target: format!("{}:{}", t.host, t.port),
                        negotiated_group: "-".into(),
                        remote_supports_pqc: remote_map
                            .get(&(t.host.to_ascii_lowercase(), t.port))
                            .copied()
                            .flatten()
                            .unwrap_or(false),
                        verdict: "ERROR".into(),
                        remediation: String::new(),
                        error: Some(err.clone()),
                    });
                }
            }
        }

        // Flush incremental results after every image so long runs never lose progress
        flush_reports(&rows, out_json, out_md)?;
    }

    Ok((rows, all_obs))
}

fn flush_reports(
    rows: &[MatrixRow],
    out_json: Option<&Path>,
    out_md: Option<&Path>,
) -> Result<(), String> {
    if let Some(json_path) = out_json {
        if let Some(parent) = json_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json_str = serde_json::to_string_pretty(rows).map_err(|e| e.to_string())?;
        fs::write(json_path, json_str).map_err(|e| e.to_string())?;
    }

    if let Some(md_path) = out_md {
        if let Some(parent) = md_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let downgrades = rows
            .iter()
            .filter(|r| r.verdict == "SilentClientDowngrade")
            .count();
        let safe = rows.iter().filter(|r| r.verdict == "QuantumSafe").count();
        let errors = rows
            .iter()
            .filter(|r| {
                matches!(
                    r.verdict.as_str(),
                    "ERROR" | "PULL_FAILED" | "NO_TLS_CAPTURED"
                )
            })
            .count();
        let mut md = format!(
            "# State of Container PQC Downgrades (`pqtrace` Matrix)\n\n\
            - **Total Container/Target Pairs Audited**: {}\n\
            - **Quantum-Safe (`X25519MLKEM768` / Hybrid PQC)**: {}\n\
            - **Silent Client Downgrades (NSA PP-26-4956 Priority #1 Exposure)**: {}\n\
            - **Errors / Pull Skips / Uncaptured**: {}\n\n\
            | Image | Target | Negotiated Group | Remote PQC | Verdict | Remediation |\n\
            |---|---|---|---|---|---|\n",
            rows.len(),
            safe,
            downgrades,
            errors
        );
        for r in rows {
            let rem = if let Some(err) = &r.error {
                format!("Error: {}", err.replace('\n', " "))
            } else if r.remediation.is_empty() {
                "-".to_string()
            } else {
                r.remediation.clone()
            };
            md.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} | `{}` | {} |\n",
                r.image, r.target, r.negotiated_group, r.remote_supports_pqc, r.verdict, rem
            ));
        }
        fs::write(md_path, md).map_err(|e| e.to_string())?;
    }

    Ok(())
}

async fn preprobe_targets(
    targets: &[MatrixTarget],
    prober: &PqcWireProber,
) -> HashMap<(String, u16), Option<bool>> {
    let mut map = HashMap::new();
    for t in targets {
        let key = (t.host.to_ascii_lowercase(), t.port);
        if map.contains_key(&key) {
            continue;
        }
        let pqc = prober
            .probe(&t.host, t.port)
            .await
            .ok()
            .map(|r| r.supports_pqc);
        map.insert(key, pqc);
    }
    map
}

async fn pull_image_with_timeout(image: &str) -> Result<(), String> {
    // Skip pull if already cached locally to avoid registry rate limits
    let inspect = Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if let Ok(st) = inspect {
        if st.success() {
            return Ok(());
        }
    }

    let fut = Command::new("docker").args(["pull", "-q", image]).output();
    let out = tokio::time::timeout(PULL_TIMEOUT, fut)
        .await
        .map_err(|_| format!("docker pull timed out after {}s", PULL_TIMEOUT.as_secs()))?
        .map_err(|e| format!("failed to run docker pull: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

async fn audit_image_against_targets(
    image: &str,
    targets: &[MatrixTarget],
    capture_image: &str,
    remote_map: &HashMap<(String, u16), Option<bool>>,
) -> Result<Vec<TlsSessionObservation>, String> {
    let run_id = Uuid::new_v4().to_string();
    let temp_dir = std::env::temp_dir().join(format!("pqtrace-audit-{run_id}"));
    fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;
    let pcap_path = temp_dir.join("trace.pcap");
    let vol_spec = format!("{}:/cap", normalize_docker_volume_path(&temp_dir));

    // 1. Launch idle target container
    let target_name = format!("pqtrace-target-{}", &run_id[..8]);
    let start_target = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &target_name,
            "--entrypoint",
            "sh",
            image,
            "-c",
            "sleep 240",
        ])
        .output()
        .await
        .map_err(|e| format!("failed to invoke docker: {e}"))?;

    if !start_target.status.success() {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(format!(
            "docker run target {} failed: {}",
            image,
            String::from_utf8_lossy(&start_target.stderr).trim()
        ));
    }

    // 2. Attach capture sidecar via `--network container:<target>` capturing all target ports
    let sidecar_name = format!("pqtrace-cap-{}", &run_id[..8]);
    let net_arg = format!("container:{target_name}");
    let mut ports: Vec<u16> = targets.iter().map(|t| t.port).collect();
    ports.sort_unstable();
    ports.dedup();
    let port_filter = ports
        .iter()
        .map(|p| format!("tcp port {p}"))
        .collect::<Vec<_>>()
        .join(" or ");

    let cap_cmd = format!(
        "if ! command -v tcpdump >/dev/null 2>&1; then apk add -q --no-cache tcpdump >/dev/null 2>&1; fi; exec tcpdump -i any -U -s 0 -w /cap/trace.pcap {port_filter}"
    );
    let start_cap = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &sidecar_name,
            "--network",
            &net_arg,
            "-v",
            &vol_spec,
            "--entrypoint",
            "sh",
            capture_image,
            "-c",
            &cap_cmd,
        ])
        .output()
        .await;

    if let Ok(out) = start_cap {
        if !out.status.success() {
            let _ = Command::new("docker")
                .args(["rm", "-f", &target_name])
                .output()
                .await;
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(format!(
                "docker capture sidecar {} failed: {}",
                capture_image,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    // Wait up to 15s for tcpdump to create /cap/trace.pcap header
    for _ in 0..60 {
        if fs::metadata(&pcap_path)
            .map(|m| m.len() >= 24)
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // 3. Trigger outbound TLS requests for ALL targets in a single container exec
    let exec_script = build_batch_tls_trigger(targets);
    let exec_fut = Command::new("docker")
        .args(["exec", &target_name, "sh", "-c", &exec_script])
        .output();
    let _ = tokio::time::timeout(EXEC_TIMEOUT, exec_fut).await;

    tokio::time::sleep(Duration::from_millis(800)).await;

    // 4. Stop sidecar cleanly (flushes pcap) & cleanup target
    let _ = Command::new("docker")
        .args(["stop", "-t", "2", &sidecar_name])
        .output()
        .await;
    let _ = Command::new("docker")
        .args(["rm", "-f", &target_name])
        .output()
        .await;

    let bytes = fs::read(&pcap_path).map_err(|e| {
        format!(
            "capture file {} missing ({e}); ensure capture image {} can run tcpdump",
            pcap_path.display(),
            capture_image
        )
    })?;
    let _ = fs::remove_dir_all(&temp_dir);

    let mut analysis = analyze_pcap_bytes(&bytes).map_err(|e| e.to_string())?;
    for sess in &mut analysis.tls_sessions {
        sess.container_image = Some(image.to_string());
        let remote_pqc = remote_map
            .get(&(sess.sni.to_ascii_lowercase(), sess.dst_port))
            .copied()
            .flatten();
        sess.remote_supports_pqc = remote_pqc;
        sess.verdict = compute_verdict(sess.posture, sess.ech_detected, remote_pqc);
        if sess.verdict != DowngradeVerdict::QuantumSafe {
            sess.remediation = Some(suggest_remediation(&RuntimeFingerprint {
                container_image: Some(image.to_string()),
                runtime_lib: None,
                openssl_version: None,
                go_version: None,
            }));
        }
    }

    Ok(analysis.tls_sessions)
}

fn build_batch_tls_trigger(targets: &[MatrixTarget]) -> String {
    let pairs_space = targets
        .iter()
        .map(|t| format!("{}:{}", t.host, t.port))
        .collect::<Vec<_>>()
        .join(" ");

    let node_list = targets
        .iter()
        .map(|t| format!("['{}',{}]", t.host, t.port))
        .collect::<Vec<_>>()
        .join(",");

    let py_list = targets
        .iter()
        .map(|t| format!("('{}',{})", t.host, t.port))
        .collect::<Vec<_>>()
        .join(",");

    let go_list = targets
        .iter()
        .map(|t| format!("\"{}:{}\"", t.host, t.port))
        .collect::<Vec<_>>()
        .join(",");

    let java_list = targets
        .iter()
        .map(|t| format!("new String[]{{\"{}\",\"{}\"}}", t.host, t.port))
        .collect::<Vec<_>>()
        .join(",");

    format!(
        r#"if command -v node >/dev/null 2>&1; then
  node -e "const tls=require('tls');const ts=[{node_list}];(async()=>{{for(const [h,p] of ts){{await new Promise(r=>{{const t=setTimeout(r,3000);const s=tls.connect(p,h,{{servername:h,rejectUnauthorized:false}},()=>{{clearTimeout(t);s.end();r();}});s.on('error',()=>{{clearTimeout(t);r();}});}});}}}})();"
elif command -v python3 >/dev/null 2>&1; then
  python3 -c "import socket,ssl;ctx=ssl._create_unverified_context();[ (lambda s: s.close())(ctx.wrap_socket(socket.create_connection((h,p),timeout=3),server_hostname=h)) if True else None for h,p in [{py_list}] if not __import__('contextlib').suppress(Exception).__enter__() or True ]" 2>/dev/null || python3 -c "import socket,ssl;ctx=ssl._create_unverified_context()
for h,p in [{py_list}]:
 try:
  s=ctx.wrap_socket(socket.create_connection((h,p),timeout=3),server_hostname=h);s.close()
 except Exception: pass"
elif command -v go >/dev/null 2>&1; then
  cat <<'EOF' >/tmp/pqprobe.go
package main
import ("crypto/tls"; "net"; "time")
func main() {{
  ts := []string{{{go_list}}}
  for _, addr := range ts {{
    h, _, _ := net.SplitHostPort(addr)
    d := &net.Dialer{{Timeout: 3 * time.Second}}
    c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{{ServerName: h, InsecureSkipVerify: true}})
    if err == nil {{ _ = c.Close() }}
  }}
  time.Sleep(200 * time.Millisecond)
}}
EOF
  go run /tmp/pqprobe.go >/dev/null 2>&1 || true
elif command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
  cat <<'EOF' >/tmp/PqProbe.java
import javax.net.ssl.*;
import java.net.*;
public class PqProbe {{
  public static void main(String[] args) throws Exception {{
    String[][] ts = new String[][]{{{java_list}}};
    SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
    for (String[] t : ts) {{
      try (SSLSocket s = (SSLSocket) f.createSocket()) {{
        s.connect(new InetSocketAddress(t[0], Integer.parseInt(t[1])), 3000);
        s.setSoTimeout(3000);
        s.startHandshake();
      }} catch (Exception ignored) {{}}
    }}
  }}
}}
EOF
  java /tmp/PqProbe.java >/dev/null 2>&1 || true
elif command -v ruby >/dev/null 2>&1; then
  ruby -rsocket -ropenssl -e "'{pairs_space}'.split.each{{|hp| h,p=hp.split(':'); begin; s=TCPSocket.new(h,p.to_i); c=OpenSSL::SSL::SSLSocket.new(s); c.hostname=h; c.connect; c.close; rescue; end }}" >/dev/null 2>&1 || true
elif command -v php >/dev/null 2>&1; then
  php -r "foreach(explode(' ','{pairs_space}') as \$hp){{ list(\$h,\$p)=explode(':',\$hp); \$ctx=stream_context_create(['ssl'=>['verify_peer'=>false,'verify_peer_name'=>false,'SNI_enabled'=>true,'peer_name'=>\$h]]); \$s=@stream_socket_client(\"tls://\$h:\$p\",\$e,\$es,3,STREAM_CLIENT_CONNECT,\$ctx); if(\$s)fclose(\$s); }}" >/dev/null 2>&1 || true
elif command -v curl >/dev/null 2>&1; then
  for hp in {pairs_space}; do h="${{hp%:*}}"; p="${{hp#*:}}"; curl -skI --max-time 5 "https://$h:$p/" >/dev/null 2>&1 || true; done
elif command -v openssl >/dev/null 2>&1; then
  for hp in {pairs_space}; do h="${{hp%:*}}"; openssl s_client -connect "$hp" -servername "$h" </dev/null >/dev/null 2>&1 || true; done
elif command -v apk >/dev/null 2>&1; then
  apk add -q --no-cache curl >/dev/null 2>&1 && for hp in {pairs_space}; do h="${{hp%:*}}"; p="${{hp#*:}}"; curl -skI --max-time 5 "https://$h:$p/" >/dev/null 2>&1 || true; done
elif command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y curl >/dev/null 2>&1 && for hp in {pairs_space}; do h="${{hp%:*}}"; p="${{hp#*:}}"; curl -skI --max-time 5 "https://$h:$p/" >/dev/null 2>&1 || true; done
fi"#
    )
}

fn normalize_docker_volume_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

pub fn split_host_port(target: &str) -> (String, u16) {
    let stripped = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .unwrap_or(target)
        .split('/')
        .next()
        .unwrap_or(target);
    if let Some((h, p)) = stripped.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (stripped.to_string(), 443)
}
