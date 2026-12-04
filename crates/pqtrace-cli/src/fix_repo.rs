use std::fs;
use std::path::{Path, PathBuf};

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
    let mut md = format!(
        "## `pqtrace` Automated Post-Quantum Remediation (NSA PP-26-4956 / RFC 10024)\n\n\
        Scanned **{}** infrastructure file(s) and detected **{}** silent PQC downgrade source(s).\n\n\
        | File | Line | Kind | Current | Upgraded To |\n\
        |---|---:|---|---|---|\n",
        summary.files_scanned,
        summary.fixes.len()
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
        assert!(pr.contains("node:22.20-slim"));

        // Apply run
        let applied = scan_and_fix_repo(&dir, true).unwrap();
        assert!(applied.fixes.iter().all(|f| f.applied));
        let new_df = fs::read_to_string(dir.join("Dockerfile")).unwrap();
        assert!(new_df.contains("FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder"));
        assert!(new_df.contains("FROM --platform=linux/amd64 node:22.20-slim AS runtime"));

        let _ = fs::remove_dir_all(&dir);
    }
}
