use pqtrace_core::remediation::RuntimeFingerprint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CgroupAttribution {
    pub container_id: Option<String>,
    pub runtime: Option<String>,
    pub pod_uid: Option<String>,
    pub cgroup_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ContainerMetadata {
    pub container_image: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TlsLibraryAttribution {
    pub runtime_lib: Option<String>,
    pub openssl_version: Option<String>,
    pub go_version: Option<String>,
    pub python_version: Option<String>,
    pub node_version: Option<String>,
    pub mapped_ssl_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessAttribution {
    pub pid: u32,
    pub cgroup_id: u64,
    pub container_id: Option<String>,
    pub container_runtime: Option<String>,
    pub container_image: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
    pub executable: Option<String>,
    pub runtime_lib: Option<String>,
    pub openssl_version: Option<String>,
    pub go_version: Option<String>,
    pub python_version: Option<String>,
    pub node_version: Option<String>,
}

impl ProcessAttribution {
    pub fn to_runtime_fingerprint(&self) -> RuntimeFingerprint {
        RuntimeFingerprint {
            container_image: self.container_image.clone(),
            runtime_lib: self.runtime_lib.clone(),
            openssl_version: self.openssl_version.clone(),
            go_version: self.go_version.clone(),
        }
    }
}

/// Parses `/proc/<pid>/cgroup` supporting cgroup v1 and v2 `docker-`, `cri-containerd-`,
/// `crio-`, `libpod-`, and `kubepods` paths.
pub fn parse_proc_cgroup(contents: &str) -> CgroupAttribution {
    let mut best_path: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next().unwrap_or_default();
        let _controllers = parts.next().unwrap_or_default();
        let path = parts.next().unwrap_or_default().trim();
        if path.is_empty() {
            continue;
        }
        if hierarchy == "0" {
            best_path = Some(path.to_string());
            break;
        }
        if best_path.is_none() || path.contains("kubepods") || path.contains("docker") {
            best_path = Some(path.to_string());
        }
    }

    let cgroup_path = best_path.unwrap_or_default();
    if cgroup_path.is_empty() {
        return CgroupAttribution::default();
    }

    let mut pod_uid: Option<String> = None;
    let mut container_id: Option<String> = None;
    let mut runtime: Option<String> = None;

    for seg in cgroup_path.split('/').filter(|s| !s.is_empty()) {
        if let Some(uid) = extract_pod_uid_from_segment(seg) {
            pod_uid = Some(uid);
        }

        let clean = seg.strip_suffix(".scope").unwrap_or(seg);
        if let Some(id) = clean.strip_prefix("docker-") {
            if is_hex_id(id) {
                runtime = Some("docker".to_string());
                container_id = Some(id.to_string());
            }
        } else if let Some(id) = clean.strip_prefix("cri-containerd-") {
            if is_hex_id(id) {
                runtime = Some("containerd".to_string());
                container_id = Some(id.to_string());
            }
        } else if let Some(id) = clean.strip_prefix("crio-") {
            if is_hex_id(id) {
                runtime = Some("cri-o".to_string());
                container_id = Some(id.to_string());
            }
        } else if let Some(id) = clean.strip_prefix("libpod-") {
            if is_hex_id(id) {
                runtime = Some("podman".to_string());
                container_id = Some(id.to_string());
            }
        } else if is_hex_id(clean) && clean.len() >= 32 {
            container_id = Some(clean.to_string());
        }
    }

    if runtime.is_none() && container_id.is_some() {
        if cgroup_path.contains("/docker/") {
            runtime = Some("docker".to_string());
        } else if cgroup_path.contains("/containerd/") || cgroup_path.contains("kubepods") {
            runtime = Some("containerd".to_string());
        }
    }

    CgroupAttribution {
        container_id,
        runtime,
        pod_uid,
        cgroup_path,
    }
}

fn extract_pod_uid_from_segment(seg: &str) -> Option<String> {
    let trimmed = seg.strip_suffix(".slice").unwrap_or(seg);
    // Use `rfind("pod")` so `kubepods-burstable-pod<uid>` matches `-pod<uid>`, not `kubepods`.
    let idx = trimmed.rfind("pod")?;
    let after = &trimmed[idx + 3..];
    if after.starts_with('s') || after.len() < 16 {
        return None;
    }
    let normalized = after.replace('_', "-");
    if normalized
        .chars()
        .all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        Some(normalized)
    } else {
        None
    }
}

fn is_hex_id(s: &str) -> bool {
    s.len() >= 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extracts unique mapped file paths from `/proc/<pid>/maps`.
pub fn parse_proc_maps(contents: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let _addr = fields.next();
        let _perms = fields.next();
        let _offset = fields.next();
        let _dev = fields.next();
        let _inode = fields.next();
        let Some(first_path_part) = fields.next() else {
            continue;
        };
        let mut full = first_path_part.to_string();
        for extra in fields {
            if extra == "(deleted)" {
                break;
            }
            full.push(' ');
            full.push_str(extra);
        }
        if full.starts_with('/') {
            paths.insert(full);
        }
    }
    paths.into_iter().collect()
}

/// Extracts OpenSSL / BoringSSL / LibreSSL version strings from ELF binary / `.rodata` bytes.
pub fn extract_openssl_version_from_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(ver) = find_version_after_prefix(bytes, b"OpenSSL ") {
        return Some(ver);
    }
    if let Some(ver) = find_version_after_prefix(bytes, b"LibreSSL ") {
        return Some(format!("LibreSSL-{ver}"));
    }
    if bytes.windows(9).any(|w| w == b"BoringSSL") {
        return Some("BoringSSL".to_string());
    }
    None
}

fn find_version_after_prefix(bytes: &[u8], prefix: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + prefix.len() < bytes.len() {
        if &bytes[i..i + prefix.len()] == prefix {
            let start = i + prefix.len();
            let mut end = start;
            while end < bytes.len() && end - start < 24 {
                let b = bytes[end];
                if b == b'.' {
                    // Stop before `..` or trailing `.` not followed by an alphanumeric segment
                    if !bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
                        break;
                    }
                    end += 1;
                } else if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end > start {
                let candidate = String::from_utf8_lossy(&bytes[start..end]).to_string();
                if candidate.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && candidate.contains('.')
                {
                    return Some(candidate);
                }
            }
        }
        i += 1;
    }
    None
}

/// Extracts Go `runtime.buildVersion` (`go1.23.x`, `go1.24.x`, ...) from `.go.buildinfo` header
/// or embedded version strings inside an ELF binary.
pub fn extract_go_version_from_bytes(bytes: &[u8]) -> Option<String> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    if let Some(pos) = bytes.windows(MAGIC.len()).position(|w| w == MAGIC) {
        if pos + 32 < bytes.len() {
            let flags = bytes[pos + 15];
            // Go 1.18+ encodes inline varint length + string starting at offset +32 when flags & 2 != 0.
            if (flags & 0x02) != 0 {
                if let Some((len, used)) = decode_uleb128(&bytes[pos + 32..]) {
                    let s_start = pos + 32 + used;
                    let s_end = s_start.saturating_add(len);
                    if s_end <= bytes.len() && len > 2 && len <= 64 {
                        if let Ok(s) = std::str::from_utf8(&bytes[s_start..s_end]) {
                            if s.starts_with("go1.") {
                                return Some(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback scan for `go1.<minor>[.<patch>]` ASCII markers in ELF rodata
    let mut i = 0;
    while i + 5 < bytes.len() {
        if &bytes[i..i + 4] == b"go1." && bytes[i + 4].is_ascii_digit() {
            // Avoid matching mid-identifier (like `algo1.2`)
            if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() {
                let mut end = i + 4;
                while end < bytes.len() && end - i < 20 {
                    let b = bytes[end];
                    if b.is_ascii_digit() || b == b'.' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let cand = String::from_utf8_lossy(&bytes[i..end])
                    .trim_end_matches('.')
                    .to_string();
                if cand.len() >= 5 {
                    return Some(cand);
                }
            }
        }
        i += 1;
    }

    None
}

fn decode_uleb128(data: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (idx, &b) in data.iter().take(4).enumerate() {
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
        shift += 7;
    }
    None
}

/// Extracts Python version (`3.10`, `3.11`, `3.12`, `3.13`, ...) from `/proc/<pid>/maps` paths.
pub fn extract_python_version_from_paths(paths: &[String]) -> Option<String> {
    for p in paths {
        if let Some(pos) = p.find("python3.") {
            let rest = &p[pos + 6..];
            let ver: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if ver.starts_with("3.") && ver.len() >= 3 {
                return Some(ver);
            }
        }
        if let Some(pos) = p.find("cpython-3") {
            let digits: String = p[pos + 8..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if digits.len() >= 3 {
                return Some(format!("{}.{}", &digits[..1], &digits[1..]));
            }
        }
    }
    None
}

/// Extracts Node.js runtime version (`v20.x.y`, `v22.x.y`, ...) from binary bytes when present.
pub fn extract_node_version_from_bytes(bytes: &[u8]) -> Option<String> {
    for prefix in [b"Node.js v".as_slice(), b"node/v".as_slice()] {
        if let Some(ver) = find_version_after_prefix(bytes, prefix) {
            return Some(format!("v{ver}"));
        }
    }
    None
}

/// Classifies TLS runtime library and version from mapped paths and sampled ELF byte slices.
pub fn classify_tls_runtime_from_maps_and_elfs(
    mapped_paths: &[String],
    elf_samples: &[(&str, &[u8])],
) -> TlsLibraryAttribution {
    let mapped_ssl_paths: Vec<String> = mapped_paths
        .iter()
        .filter(|p| {
            p.contains("libssl.so")
                || p.contains("libcrypto.so")
                || p.contains("_ssl.")
                || p.ends_with("/node")
        })
        .cloned()
        .collect();

    let python_version = extract_python_version_from_paths(mapped_paths);
    let mut openssl_version = None;
    let mut go_version = None;
    let mut node_version = None;

    for (path, bytes) in elf_samples {
        if openssl_version.is_none() {
            openssl_version = extract_openssl_version_from_bytes(bytes);
        }
        if go_version.is_none() {
            go_version = extract_go_version_from_bytes(bytes);
        }
        if node_version.is_none()
            && (path.ends_with("/node") || path.contains("/nodejs") || path == &"node")
        {
            node_version = extract_node_version_from_bytes(bytes);
        }
    }

    let has_node_path = mapped_paths
        .iter()
        .any(|p| p.ends_with("/node") || p.contains("/node/"))
        || elf_samples
            .iter()
            .any(|(p, _)| p.ends_with("/node") || *p == "node");

    let runtime_lib = if let Some(go) = &go_version {
        Some(format!("go-crypto-tls-{go}"))
    } else if let Some(py) = &python_version {
        match &openssl_version {
            Some(ossl) => Some(format!("python-{py}/openssl-{ossl}")),
            None => Some(format!("python-{py}")),
        }
    } else if has_node_path || node_version.is_some() {
        match (&node_version, &openssl_version) {
            (Some(nv), Some(ossl)) => Some(format!("node-{nv}/openssl-{ossl}")),
            (None, Some(ossl)) => Some(format!("node/openssl-{ossl}")),
            (Some(nv), None) => Some(format!("node-{nv}")),
            (None, None) => Some("node".to_string()),
        }
    } else if let Some(ossl) = &openssl_version {
        if ossl == "BoringSSL" || ossl.starts_with("LibreSSL-") {
            Some(ossl.to_ascii_lowercase())
        } else {
            Some(format!("openssl-{ossl}"))
        }
    } else {
        None
    };

    TlsLibraryAttribution {
        runtime_lib,
        openssl_version,
        go_version,
        python_version,
        node_version,
        mapped_ssl_paths,
    }
}

/// Parses Docker Engine `/containers/<id>/json` response body for image & Kubernetes labels.
pub fn parse_docker_inspect_json(json_str: &str) -> Option<ContainerMetadata> {
    let val: serde_json::Value = serde_json::from_str(json_str).ok()?;
    let config = val.get("Config")?;
    let image = config
        .get("Image")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let labels = config.get("Labels");
    let pod_name = labels
        .and_then(|l| l.get("io.kubernetes.pod.name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let namespace = labels
        .and_then(|l| l.get("io.kubernetes.pod.namespace"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    Some(ContainerMetadata {
        container_image: image,
        pod_name,
        namespace,
    })
}

/// Parses OCI / containerd runtime `config.json` for image & Kubernetes pod annotations.
pub fn parse_oci_config_json(json_str: &str) -> Option<ContainerMetadata> {
    let val: serde_json::Value = serde_json::from_str(json_str).ok()?;
    let ann = val.get("annotations");
    let container_image = ann
        .and_then(|a| {
            a.get("io.kubernetes.cri.image-name")
                .or_else(|| a.get("org.opencontainers.image.ref.name"))
        })
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let pod_name = ann
        .and_then(|a| a.get("io.kubernetes.pod.name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let namespace = ann
        .and_then(|a| a.get("io.kubernetes.pod.namespace"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    Some(ContainerMetadata {
        container_image,
        pod_name,
        namespace,
    })
}

#[cfg(target_os = "linux")]
pub mod linux_live {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::io::Read;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    const MAX_ELF_READ_BYTES: usize = 32 * 1024 * 1024;
    const ATTR_CACHE_TTL: Duration = Duration::from_secs(60);

    static CACHE: std::sync::OnceLock<Mutex<HashMap<(u32, u64), (Instant, ProcessAttribution)>>> =
        std::sync::OnceLock::new();

    fn cache() -> &'static Mutex<HashMap<(u32, u64), (Instant, ProcessAttribution)>> {
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Resolves `(pid, cgroup_id)` on Linux by inspecting `/proc/<pid>/cgroup`, `/proc/<pid>/maps`,
    /// `/proc/<pid>/exe`, ELF strings/buildinfo, and local Docker/containerd metadata sockets.
    pub async fn resolve_pid_cgroup(pid: u32, cgroup_id: u64) -> ProcessAttribution {
        if let Ok(guard) = cache().lock() {
            if let Some((ts, cached)) = guard.get(&(pid, cgroup_id)) {
                if ts.elapsed() < ATTR_CACHE_TTL {
                    return cached.clone();
                }
            }
        }

        let mut attr = ProcessAttribution {
            pid,
            cgroup_id,
            ..Default::default()
        };

        if let Ok(cg_text) = fs::read_to_string(format!("/proc/{pid}/cgroup")) {
            let cg = parse_proc_cgroup(&cg_text);
            attr.container_id = cg.container_id;
            attr.container_runtime = cg.runtime;
            attr.pod_uid = cg.pod_uid;
        }

        if let Ok(exe_path) = fs::read_link(format!("/proc/{pid}/exe")) {
            attr.executable = Some(exe_path.to_string_lossy().to_string());
        }

        let mapped_paths = fs::read_to_string(format!("/proc/{pid}/maps"))
            .map(|m| parse_proc_maps(&m))
            .unwrap_or_default();

        let mut candidate_paths: Vec<String> = mapped_paths
            .iter()
            .filter(|p| {
                p.contains("libssl.so") || p.contains("libcrypto.so") || p.ends_with("/node")
            })
            .cloned()
            .collect();
        if let Some(exe) = &attr.executable {
            if !candidate_paths.contains(exe) {
                candidate_paths.push(exe.clone());
            }
        }

        let mut owned_samples: Vec<(String, Vec<u8>)> = Vec::new();
        for p in candidate_paths.into_iter().take(6) {
            if let Ok(bytes) = read_bounded_file(Path::new(&p), MAX_ELF_READ_BYTES) {
                owned_samples.push((p, bytes));
            }
        }

        let borrowed: Vec<(&str, &[u8])> = owned_samples
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        let tls_attr = classify_tls_runtime_from_maps_and_elfs(&mapped_paths, &borrowed);
        attr.runtime_lib = tls_attr.runtime_lib;
        attr.openssl_version = tls_attr.openssl_version;
        attr.go_version = tls_attr.go_version;
        attr.python_version = tls_attr.python_version;
        attr.node_version = tls_attr.node_version;

        if let Some(cid) = attr.container_id.as_deref() {
            if let Some(meta) = query_local_container_metadata(cid).await {
                attr.container_image = meta.container_image;
                attr.pod_name = meta.pod_name;
                attr.namespace = meta.namespace;
            }
        }

        if attr.pod_name.is_none() || attr.namespace.is_none() || attr.container_image.is_none() {
            if let Ok(env_bytes) = fs::read(format!("/proc/{pid}/environ")) {
                fill_from_proc_environ(&env_bytes, &mut attr);
            }
        }

        if let Ok(mut guard) = cache().lock() {
            if guard.len() > 2048 {
                guard.clear();
            }
            guard.insert((pid, cgroup_id), (Instant::now(), attr.clone()));
        }

        attr
    }

    fn read_bounded_file(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
        let f = fs::File::open(path)?;
        let mut buf = Vec::new();
        f.take(limit as u64).read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn fill_from_proc_environ(env_bytes: &[u8], attr: &mut ProcessAttribution) {
        for item in env_bytes.split(|&b| b == 0) {
            let Ok(s) = std::str::from_utf8(item) else {
                continue;
            };
            if let Some((k, v)) = s.split_once('=') {
                match k {
                    "HOSTNAME" if attr.pod_name.is_none() => attr.pod_name = Some(v.to_string()),
                    "POD_NAMESPACE" | "KUBERNETES_NAMESPACE" if attr.namespace.is_none() => {
                        attr.namespace = Some(v.to_string());
                    }
                    "CONTAINER_IMAGE" if attr.container_image.is_none() => {
                        attr.container_image = Some(v.to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    async fn query_local_container_metadata(container_id: &str) -> Option<ContainerMetadata> {
        // 1. Check containerd OCI runtime bundle config.json when host /run/containerd is mounted
        for ns_dir in ["k8s.io", "default", "moby"] {
            let cfg_path = format!(
                "/run/containerd/io.containerd.runtime.v2.task/{ns_dir}/{container_id}/config.json"
            );
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                if let Some(meta) = parse_oci_config_json(&raw) {
                    if meta.container_image.is_some() || meta.pod_name.is_some() {
                        return Some(meta);
                    }
                }
            }
        }

        // 2. Query Docker Engine Unix socket if mounted
        for sock_path in ["/var/run/docker.sock", "/run/docker.sock"] {
            if Path::new(sock_path).exists() {
                if let Some(meta) = query_docker_socket(sock_path, container_id).await {
                    return Some(meta);
                }
            }
        }

        None
    }

    async fn query_docker_socket(sock_path: &str, container_id: &str) -> Option<ContainerMetadata> {
        let mut stream = UnixStream::connect(sock_path).await.ok()?;
        let req = format!(
            "GET /containers/{container_id}/json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(750), stream.read_to_end(&mut resp))
            .await
            .ok()?;
        let text = String::from_utf8_lossy(&resp);
        let (_, body) = text.split_once("\r\n\r\n")?;
        parse_docker_inspect_json(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v1_and_v2_docker_containerd_and_kubepods_paths() {
        let cg_v2_k8s = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod7f8a9b0c_1122_3344_5566_778899aabbcc.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n";
        let a1 = parse_proc_cgroup(cg_v2_k8s);
        assert_eq!(a1.runtime.as_deref(), Some("containerd"));
        assert_eq!(
            a1.container_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            a1.pod_uid.as_deref(),
            Some("7f8a9b0c-1122-3344-5566-778899aabbcc")
        );

        let cg_v1_docker = "11:memory:/docker/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n5:cpuacct:/docker/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n";
        let a2 = parse_proc_cgroup(cg_v1_docker);
        assert_eq!(a2.runtime.as_deref(), Some("docker"));
        assert_eq!(
            a2.container_id.as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );

        let cg_v2_docker_scope =
            "0::/system.slice/docker-aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899.scope\n";
        let a3 = parse_proc_cgroup(cg_v2_docker_scope);
        assert_eq!(a3.runtime.as_deref(), Some("docker"));
        assert_eq!(
            a3.container_id.as_deref(),
            Some("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")
        );
    }

    #[test]
    fn extracts_openssl_python_node_and_go_buildinfo_from_maps_and_elf_bytes() {
        let maps = "\
55aa0000-55ab0000 r-xp 00000000 08:01 100 /usr/local/bin/node\n\
7f100000-7f200000 r-xp 00000000 08:01 101 /usr/lib/x86_64-linux-gnu/libssl.so.3\n";
        let parsed_maps = parse_proc_maps(maps);
        assert_eq!(parsed_maps.len(), 2);

        let node_elf = b"\x7fELF...Node.js v20.18.0...OpenSSL 3.0.13 30 Jan 2024...";
        let node_attr = classify_tls_runtime_from_maps_and_elfs(
            &parsed_maps,
            &[("/usr/local/bin/node", node_elf)],
        );
        assert_eq!(node_attr.openssl_version.as_deref(), Some("3.0.13"));
        assert_eq!(node_attr.node_version.as_deref(), Some("v20.18.0"));
        assert_eq!(
            node_attr.runtime_lib.as_deref(),
            Some("node-v20.18.0/openssl-3.0.13")
        );

        // Python _ssl path + libssl.so.3
        let py_maps = parse_proc_maps(
            "7f01-7f02 r-xp 00000000 08:01 200 /usr/local/lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so\n\
             7f03-7f04 r-xp 00000000 08:01 201 /usr/lib/x86_64-linux-gnu/libssl.so.3\n",
        );
        let py_attr = classify_tls_runtime_from_maps_and_elfs(
            &py_maps,
            &[(
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                b"OpenSSL 3.5.0 8 Apr 2025",
            )],
        );
        assert_eq!(py_attr.python_version.as_deref(), Some("3.12"));
        assert_eq!(py_attr.openssl_version.as_deref(), Some("3.5.0"));
        assert_eq!(
            py_attr.runtime_lib.as_deref(),
            Some("python-3.12/openssl-3.5.0")
        );

        // Synthetic Go .go.buildinfo ELF section (magic + ptrSize=8 + flags=2 + 16 pad + varint len + version)
        let mut go_23_elf = vec![0u8; 32];
        go_23_elf[..14].copy_from_slice(b"\xff Go buildinf:");
        go_23_elf[14] = 8;
        go_23_elf[15] = 2;
        go_23_elf.push(8); // len("go1.23.4")
        go_23_elf.extend_from_slice(b"go1.23.4");
        assert_eq!(
            extract_go_version_from_bytes(&go_23_elf).as_deref(),
            Some("go1.23.4")
        );

        let mut go_24_elf = vec![0u8; 32];
        go_24_elf[..14].copy_from_slice(b"\xff Go buildinf:");
        go_24_elf[14] = 8;
        go_24_elf[15] = 2;
        go_24_elf.push(8);
        go_24_elf.extend_from_slice(b"go1.24.2");
        let go_attr = classify_tls_runtime_from_maps_and_elfs(
            &["/app/api-server".to_string()],
            &[("/app/api-server", &go_24_elf)],
        );
        assert_eq!(go_attr.go_version.as_deref(), Some("go1.24.2"));
        assert_eq!(
            go_attr.runtime_lib.as_deref(),
            Some("go-crypto-tls-go1.24.2")
        );
    }

    #[test]
    fn parses_docker_and_oci_container_metadata_json() {
        let docker_json = r#"{
            "Config": {
                "Image": "node:20-slim",
                "Labels": {
                    "io.kubernetes.pod.name": "checkout-7f9b",
                    "io.kubernetes.pod.namespace": "payments"
                }
            }
        }"#;
        let meta = parse_docker_inspect_json(docker_json).unwrap();
        assert_eq!(meta.container_image.as_deref(), Some("node:20-slim"));
        assert_eq!(meta.pod_name.as_deref(), Some("checkout-7f9b"));
        assert_eq!(meta.namespace.as_deref(), Some("payments"));

        let oci_json = r#"{
            "annotations": {
                "io.kubernetes.cri.image-name": "golang:1.23-alpine",
                "io.kubernetes.pod.name": "edge-proxy-0",
                "io.kubernetes.pod.namespace": "ingress"
            }
        }"#;
        let oci = parse_oci_config_json(oci_json).unwrap();
        assert_eq!(oci.container_image.as_deref(), Some("golang:1.23-alpine"));
        assert_eq!(oci.pod_name.as_deref(), Some("edge-proxy-0"));
        assert_eq!(oci.namespace.as_deref(), Some("ingress"));
    }

    #[test]
    fn feeds_process_attribution_into_remediation_engine() {
        let attr = ProcessAttribution {
            pid: 4242,
            cgroup_id: 99,
            container_id: Some("0123456789abcdef".into()),
            container_runtime: Some("containerd".into()),
            container_image: Some("node:20-slim".into()),
            pod_uid: Some("7f8a9b0c-1122-3344-5566-778899aabbcc".into()),
            pod_name: Some("checkout-7f9b".into()),
            namespace: Some("payments".into()),
            executable: Some("/usr/local/bin/node".into()),
            runtime_lib: Some("node-v20.18.0/openssl-3.0.13".into()),
            openssl_version: Some("3.0.13".into()),
            go_version: None,
            python_version: None,
            node_version: Some("v20.18.0".into()),
        };
        let rem = pqtrace_core::remediation::suggest_remediation(&attr.to_runtime_fingerprint());
        assert!(rem.contains("node:22.20-slim"));
    }
}
