use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixKind {
    DockerfileBaseImage,
    TerraformTlsPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoFix {
    pub file: String,
    pub line: usize,
    pub kind: FixKind,
    pub current: String,
    pub replacement: String,
    pub rationale: String,
    pub applied: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct FixRepoSummary {
    pub files_scanned: usize,
    pub fixes: Vec<RepoFix>,
    pub unified_diff: String,
}

/// Scans `root` recursively for `Dockerfile*` and `*.tf` files, identifies quantum-downgrading
/// container base images and legacy AWS ALB / CloudFront TLS policies, and optionally applies fixes.
pub fn scan_and_fix_repo(root: &Path, apply: bool) -> Result<FixRepoSummary, String> {
    let mut files = Vec::new();
    collect_files(root, &mut files)?;
    files.sort();

    let mut summary = FixRepoSummary::default();
    let mut diffs = Vec::new();

    for path in files {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let is_dockerfile = name.starts_with("Dockerfile");
        let is_tf = name.ends_with(".tf");
        if !is_dockerfile && !is_tf {
            continue;
        }

        summary.files_scanned += 1;
        let original = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        let (updated, mut file_fixes) = if is_dockerfile {
            rewrite_dockerfile(&rel, &original, apply)
        } else {
            rewrite_terraform(&rel, &original, apply)
        };

        if !file_fixes.is_empty() {
            diffs.push(build_line_diff(&rel, &original, &updated));
            if apply && updated != original {
                fs::write(&path, &updated)
                    .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
            }
            summary.fixes.append(&mut file_fixes);
        }
    }

    summary.unified_diff = diffs.join("\n");
    Ok(summary)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if dir.is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if path.is_dir() {
            if matches!(
                fname,
                ".git" | "target" | "node_modules" | ".venv" | ".pytest_cache"
            ) {
                continue;
            }
            collect_files(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn rewrite_dockerfile(rel: &str, content: &str, apply: bool) -> (String, Vec<RepoFix>) {
    let mut out_lines = Vec::new();
    let mut fixes = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        if let Some((new_line, old_img, new_img, rationale)) = rewrite_from_line(line) {
            fixes.push(RepoFix {
                file: rel.to_string(),
                line: idx + 1,
                kind: FixKind::DockerfileBaseImage,
                current: old_img,
                replacement: new_img,
                rationale,
                applied: apply,
            });
            out_lines.push(new_line);
        } else {
            out_lines.push(line.to_string());
        }
    }

    let mut joined = out_lines.join("\n");
    if content.ends_with('\n') {
        joined.push('\n');
    }
    (joined, fixes)
}

fn rewrite_from_line(line: &str) -> Option<(String, String, String, String)> {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let indent = &line[..indent_len];

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() < 2 || !tokens[0].eq_ignore_ascii_case("FROM") {
        return None;
    }

    // Preserve any `--platform=...` or `--...` flags before the image reference
    let mut img_idx = 1usize;
    while img_idx < tokens.len() && tokens[img_idx].starts_with("--") {
        img_idx += 1;
    }
    if img_idx >= tokens.len() {
        return None;
    }

    let image = tokens[img_idx];
    let (new_image, rationale) = upgrade_docker_image_tag(image)?;

    let mut rebuilt = Vec::with_capacity(tokens.len());
    rebuilt.push(tokens[0].to_string());
    for t in &tokens[1..img_idx] {
        rebuilt.push((*t).to_string());
    }
    rebuilt.push(new_image.clone());
    // Preserve `AS <alias>` and trailing comments
    for t in &tokens[img_idx + 1..] {
        rebuilt.push((*t).to_string());
    }

    Some((
        format!("{indent}{}", rebuilt.join(" ")),
        image.to_string(),
        new_image,
        rationale,
    ))
}

fn upgrade_docker_image_tag(image: &str) -> Option<(String, String)> {
    let low = image.to_ascii_lowercase();
    if low.starts_with("node:18") || low.starts_with("node:20") {
        let suffix = if low.contains("alpine") {
            "node:22.20-alpine"
        } else {
            "node:22.20-slim"
        };
        return Some((
            suffix.to_string(),
            "OpenSSL 3.0.x in Node 18/20 silently downgrades outbound TLS to X25519; upgrade to Node 22.20+ (OpenSSL 3.5+ / X25519MLKEM768).".to_string(),
        ));
    }
    if low.starts_with("python:3.11")
        || (low.starts_with("python:3.12") && low.contains("bookworm"))
    {
        return Some((
            "python:3.13-slim".to_string(),
            "Debian Bookworm OpenSSL 3.0.x lacks RFC 10024 ML-KEM; upgrade to python:3.13-slim (Trixie / OpenSSL 3.5+).".to_string(),
        ));
    }
    if low.starts_with("ubuntu:22.04") {
        return Some((
            "ubuntu:24.04".to_string(),
            "Upgrade ubuntu:22.04 (OpenSSL 3.0.2) toward PQC-capable baseline ubuntu:24.04+ / OpenSSL 3.5.".to_string(),
        ));
    }
    if low.starts_with("debian:bookworm") || low.starts_with("debian:bullseye") {
        return Some((
            "debian:trixie-slim".to_string(),
            "Upgrade legacy Debian Bookworm/Bullseye (OpenSSL <=3.0.x) to debian:trixie-slim (OpenSSL 3.5+).".to_string(),
        ));
    }
    if low.starts_with("alpine:3.18")
        || low.starts_with("alpine:3.19")
        || low.starts_with("alpine:3.20")
    {
        return Some((
            "alpine:3.24".to_string(),
            "Upgrade Alpine <=3.20 (OpenSSL 3.3.x) to alpine:3.24 (OpenSSL 3.5+ with X25519MLKEM768).".to_string(),
        ));
    }
    if low.starts_with("golang:1.22") || low.starts_with("golang:1.23") {
        let target = if low.contains("alpine") {
            "golang:1.24-alpine"
        } else {
            "golang:1.24"
        };
        return Some((
            target.to_string(),
            "Go <=1.23 crypto/tls does not enable X25519MLKEM768 by default; upgrade to Go 1.24+."
                .to_string(),
        ));
    }
    None
}

fn rewrite_terraform(rel: &str, content: &str, apply: bool) -> (String, Vec<RepoFix>) {
    let mut out_lines = Vec::new();
    let mut fixes = Vec::new();

    let legacy_alb_policies = [
        "ELBSecurityPolicy-2016-08",
        "ELBSecurityPolicy-TLS-1-2-2017-01",
        "ELBSecurityPolicy-FS-1-2-2019-08",
        "ELBSecurityPolicy-TLS13-1-2-2021-06",
    ];
    let legacy_cf_policies = ["TLSv1.2_2019", "TLSv1.2_2021", "TLSv1.1_2016", "TLSv1"];

    for (idx, line) in content.lines().enumerate() {
        let mut new_line = line.to_string();
        for pat in legacy_alb_policies {
            if line.contains(pat) {
                let target = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09";
                new_line = line.replace(pat, target);
                fixes.push(RepoFix {
                    file: rel.to_string(),
                    line: idx + 1,
                    kind: FixKind::TerraformTlsPolicy,
                    current: pat.to_string(),
                    replacement: target.to_string(),
                    rationale: "AWS ALB legacy TLS policy lacks X25519MLKEM768 hybrid PQC support; upgrade to ELBSecurityPolicy-TLS13-1-2-PQ-2025-09.".to_string(),
                    applied: apply,
                });
                break;
            }
        }
        if new_line == line {
            for pat in legacy_cf_policies {
                if line.contains(pat) && line.contains("minimum_protocol_version") {
                    let target = "TLSv1.2_2025";
                    new_line = line.replace(pat, target);
                    fixes.push(RepoFix {
                        file: rel.to_string(),
                        line: idx + 1,
                        kind: FixKind::TerraformTlsPolicy,
                        current: pat.to_string(),
                        replacement: target.to_string(),
                        rationale: "CloudFront legacy TLS policy misses modern TLS 1.3 hybrid PQC cipher/group defaults; upgrade to TLSv1.2_2025.".to_string(),
                        applied: apply,
                    });
                    break;
                }
            }
        }
        out_lines.push(new_line);
    }

    let mut joined = out_lines.join("\n");
    if content.ends_with('\n') {
        joined.push('\n');
    }
    (joined, fixes)
}

fn build_line_diff(rel: &str, before: &str, after: &str) -> String {
    let mut out = format!("--- a/{rel}\n+++ b/{rel}\n");
    let b_lines: Vec<&str> = before.lines().collect();
    let a_lines: Vec<&str> = after.lines().collect();
    for (i, (bl, al)) in b_lines.iter().zip(a_lines.iter()).enumerate() {
        if bl != al {
            out.push_str(&format!("@@ -{},1 +{},1 @@\n-{bl}\n+{al}\n", i + 1, i + 1));
        }
    }
    out
}

pub fn render_pr_body(summary: &FixRepoSummary) -> String {
    let docker_count = summary
        .fixes
        .iter()
        .filter(|f| f.kind == FixKind::DockerfileBaseImage)
        .count();
    let tf_count = summary
        .fixes
        .iter()
        .filter(|f| f.kind == FixKind::TerraformTlsPolicy)
        .count();
    let total = summary.fixes.len();

    let mut md = format!(
        "## `pqtrace` Automated Post-Quantum Remediation (NSA PP-26-4956 / RFC 10024)\n\n\
        Scanned **{}** infrastructure file(s) and remediated **{}** silent PQC downgrade source(s) (**{}** Dockerfile base image(s), **{}** Terraform TLS policy rule(s)).\n\n\
        ### Before / After CycloneDX 1.6 CBOM Risk Reduction\n\n\
        | Risk Dimension | Before (`v0.1` / Classical) | After (`pqtrace fix-repo`) |\n\
        |---|---|---|\n\
        | **Silent PQC Downgrades / Legacy Policies** | **{total}** (`Priority1EccExit` / `LegacyClassical`) | **0** (`QuantumSafe`) |\n\
        | **Negotiated Key Exchange (`NamedGroup`)** | `X25519` (`0x001D`) / TLS 1.2 ECDHE | `X25519MLKEM768` (`0x11EC`, NIST PQ Level 3) |\n\
        | **Container Base Runtimes** | {docker_count} legacy image(s) (OpenSSL <=3.3 / Go <=1.23) | {docker_count} upgraded image(s) (OpenSSL 3.5+ / Go 1.24+) |\n\
        | **Cloud Ingress Policies** | {tf_count} classical ALB/CloudFront policy(s) | {tf_count} PQ-ready policy(s) (`ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` / `TLSv1.2_2025`) |\n\n\
        ### Detailed Remediation Plan\n\n\
        | File | Line | Kind | Current | Upgraded To |\n\
        |---|---:|---|---|---|\n",
        summary.files_scanned, total, docker_count, tf_count
    );
    for f in &summary.fixes {
        md.push_str(&format!(
            "| `{}` | {} | `{:?}` | `{}` | `{}` |\n",
            f.file, f.line, f.kind, f.current, f.replacement
        ));
    }
    if !summary.unified_diff.is_empty() {
        md.push_str("\n### Patch Preview\n```diff\n");
        md.push_str(&summary.unified_diff);
        md.push_str("\n```\n");
    }
    md
}

pub fn build_pr_branch_name(timestamp: &str) -> String {
    format!("pqtrace/pqc-remediation-{timestamp}")
}

/// Parses a GitHub `owner/repo` slug from an HTTPS or SSH git remote URL.
pub fn parse_github_repo_slug(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim().trim_end_matches('/');
    let path = if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("ssh://git@github.com/") {
        rest
    } else {
        let idx = trimmed.find("github.com/")?;
        &trimmed[idx + "github.com/".len()..]
    };
    let clean = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = clean.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    if owner.is_empty() || repo.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

#[derive(Debug, Clone, Serialize)]
pub struct CreatedPrInfo {
    pub branch: String,
    pub base_branch: String,
    pub repo: String,
    pub pr_url: String,
}

/// Creates branch `pqtrace/pqc-remediation-<timestamp>`, commits modified files, pushes, and opens a GitHub PR
/// using `GITHUB_TOKEN` + GitHub REST API (or `gh pr create` fallback).
pub async fn create_remediation_pr(
    root: &Path,
    summary: &FixRepoSummary,
    repo_override: Option<&str>,
    base_branch_override: Option<&str>,
    github_token: Option<&str>,
) -> Result<CreatedPrInfo, String> {
    if summary.fixes.is_empty() {
        return Err("no remediations found; skipping PR creation".to_string());
    }

    let git_root_out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("failed to execute git: {e}"))?;
    if !git_root_out.status.success() {
        return Err(format!(
            "target path {} is not inside a git repository: {}",
            root.display(),
            String::from_utf8_lossy(&git_root_out.stderr).trim()
        ));
    }
    let git_root = PathBuf::from(String::from_utf8_lossy(&git_root_out.stdout).trim());

    let repo = match repo_override {
        Some(r) if !r.trim().is_empty() => r.trim().to_string(),
        _ => {
            let remote_out = Command::new("git")
                .arg("-C")
                .arg(&git_root)
                .args(["remote", "get-url", "origin"])
                .output()
                .map_err(|e| format!("failed to inspect git remote origin: {e}"))?;
            if !remote_out.status.success() {
                return Err("unable to determine GitHub repo; pass --repo <owner/repo>".to_string());
            }
            let url = String::from_utf8_lossy(&remote_out.stdout);
            parse_github_repo_slug(&url).ok_or_else(|| {
                format!(
                    "origin remote '{}' is not a recognized GitHub URL; pass --repo <owner/repo>",
                    url.trim()
                )
            })?
        }
    };

    let base_branch = match base_branch_override {
        Some(b) if !b.trim().is_empty() => b.trim().to_string(),
        _ => detect_base_branch(&git_root).unwrap_or_else(|| "main".to_string()),
    };

    let ts = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let branch = build_pr_branch_name(&ts);

    run_git(&git_root, &["checkout", "-b", &branch])?;

    let mut unique_files: Vec<String> = summary.fixes.iter().map(|f| f.file.clone()).collect();
    unique_files.sort();
    unique_files.dedup();
    for rel in &unique_files {
        let abs = root.join(rel);
        let add_target = abs.to_string_lossy().to_string();
        run_git(&git_root, &["add", &add_target])?;
    }

    let commit_msg = format!(
        "fix(crypto): remediate {} silent PQC TLS downgrade(s) (NSA PP-26-4956)",
        summary.fixes.len()
    );
    run_git(&git_root, &["commit", "-m", &commit_msg])?;
    run_git(&git_root, &["push", "-u", "origin", &branch])?;

    let title = format!(
        "fix(crypto): remediate {} silent PQC TLS downgrade(s) [pqtrace]",
        summary.fixes.len()
    );
    let body = render_pr_body(summary);

    let token = github_token
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("GITHUB_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty())
        });

    let pr_url = if let Some(tok) = token {
        open_github_pr_with_base_url(
            "https://api.github.com",
            &repo,
            &title,
            &branch,
            &base_branch,
            &body,
            &tok,
        )
        .await?
    } else {
        open_pr_with_gh_cli(&git_root, &repo, &title, &branch, &base_branch, &body)?
    };

    Ok(CreatedPrInfo {
        branch,
        base_branch,
        repo,
        pr_url,
    })
}

fn detect_base_branch(git_root: &Path) -> Option<String> {
    let sym = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
        .output()
        .ok()?;
    if sym.status.success() {
        let s = String::from_utf8_lossy(&sym.stdout).trim().to_string();
        return Some(s.strip_prefix("origin/").unwrap_or(&s).to_string());
    }
    let cur = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if cur.status.success() {
        let s = String::from_utf8_lossy(&cur.stdout).trim().to_string();
        if s != "HEAD" && !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn run_git(git_root: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

pub async fn open_github_pr_with_base_url(
    api_base: &str,
    repo: &str,
    title: &str,
    head: &str,
    base: &str,
    body: &str,
    token: &str,
) -> Result<String, String> {
    let url = format!("{}/repos/{repo}/pulls", api_base.trim_end_matches('/'));
    let payload = serde_json::json!({
        "title": title,
        "head": head,
        "base": base,
        "body": body,
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .post(&url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", concat!("pqtrace/", env!("CARGO_PKG_VERSION")))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("GitHub PR API request failed: {e}"))?;

    let status = resp.status();
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid GitHub API response ({status}): {e}"))?;
    if !status.is_success() {
        return Err(format!("GitHub PR API returned {status}: {json}"));
    }
    Ok(json
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string())
}

fn open_pr_with_gh_cli(
    git_root: &Path,
    repo: &str,
    title: &str,
    head: &str,
    base: &str,
    body: &str,
) -> Result<String, String> {
    let out = Command::new("gh")
        .current_dir(git_root)
        .args([
            "pr", "create", "--repo", repo, "--title", title, "--body", body, "--base", base,
            "--head", head,
        ])
        .output()
        .map_err(|e| {
            format!("GITHUB_TOKEN not set and failed to invoke `gh` CLI ({e}); pass GITHUB_TOKEN or install gh")
        })?;
    if !out.status.success() {
        return Err(format!(
            "`gh pr create` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn rewrites_multistage_dockerfile_preserving_platform_and_alias_plus_terraform() {
        let dir = std::env::temp_dir().join(format!("pqtrace-fixrepo-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let dockerfile = "\
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS builder
RUN go build -o /app
FROM --platform=linux/amd64 node:20-slim AS runtime
COPY --from=builder /app /app
";
        fs::write(dir.join("Dockerfile"), dockerfile).unwrap();

        let tf = r#"
resource "aws_lb_listener" "https" {
  port            = 443
  protocol        = "HTTPS"
  ssl_policy      = "ELBSecurityPolicy-2016-08"
}
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
"#;
        fs::write(dir.join("infra.tf"), tf).unwrap();

        // Dry run (--diff)
        let dry = scan_and_fix_repo(&dir, false).unwrap();
        assert_eq!(dry.files_scanned, 2);
        assert_eq!(dry.fixes.len(), 4);
        assert!(dry
            .unified_diff
            .contains("-FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS builder"));
        assert!(dry
            .unified_diff
            .contains("+FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder"));
        assert!(dry
            .unified_diff
            .contains("+FROM --platform=linux/amd64 node:22.20-slim AS runtime"));
        assert!(dry
            .unified_diff
            .contains("ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"));
        assert!(dry.unified_diff.contains("TLSv1.2_2025"));

        let pr = render_pr_body(&dry);
        assert!(pr.contains("NSA PP-26-4956"));
        assert!(pr.contains("Before / After CycloneDX 1.6 CBOM Risk Reduction"));
        assert!(pr.contains("node:22.20-slim"));

        // Apply run
        let applied = scan_and_fix_repo(&dir, true).unwrap();
        assert!(applied.fixes.iter().all(|f| f.applied));
        let new_df = fs::read_to_string(dir.join("Dockerfile")).unwrap();
        assert!(new_df.contains("FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder"));
        assert!(new_df.contains("FROM --platform=linux/amd64 node:22.20-slim AS runtime"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_github_remotes_and_builds_pr_branch_names() {
        assert_eq!(
            parse_github_repo_slug("https://github.com/notnotdurgesh/pqtrace.git").as_deref(),
            Some("notnotdurgesh/pqtrace")
        );
        assert_eq!(
            parse_github_repo_slug("git@github.com:acme/payments-api.git").as_deref(),
            Some("acme/payments-api")
        );
        assert_eq!(
            build_pr_branch_name("20261205-104500"),
            "pqtrace/pqc-remediation-20261205-104500"
        );
    }

    #[tokio::test]
    async fn opens_github_pr_via_rest_api() {
        use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let cap_clone = captured.clone();
        let app = Router::new()
            .route(
                "/repos/notnotdurgesh/pqtrace/pulls",
                post(
                    |State(st): State<Arc<Mutex<Option<serde_json::Value>>>>,
                     Json(body): Json<serde_json::Value>| async move {
                        *st.lock().unwrap() = Some(body);
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "html_url": "https://github.com/notnotdurgesh/pqtrace/pull/42"
                            })),
                        )
                    },
                ),
            )
            .with_state(cap_clone);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let pr_url = open_github_pr_with_base_url(
            &format!("http://{addr}"),
            "notnotdurgesh/pqtrace",
            "fix(crypto): remediate PQC downgrades",
            "pqtrace/pqc-remediation-20261205-104500",
            "main",
            "## Summary",
            "ghp_test_token",
        )
        .await
        .unwrap();
        assert_eq!(pr_url, "https://github.com/notnotdurgesh/pqtrace/pull/42");
        let sent = captured.lock().unwrap().clone().unwrap();
        assert_eq!(sent["head"], "pqtrace/pqc-remediation-20261205-104500");
        assert_eq!(sent["base"], "main");
    }
}
