use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeFingerprint {
    pub container_image: Option<String>,
    pub runtime_lib: Option<String>,
    pub openssl_version: Option<String>,
    pub go_version: Option<String>,
}

/// Suggests concrete base-image or runtime upgrades when a container silently downgrades TLS.
pub fn suggest_remediation(fp: &RuntimeFingerprint) -> String {
    if let Some(img) = fp.container_image.as_deref() {
        let low = img.to_ascii_lowercase();
        if low.starts_with("node:18") || low.starts_with("node:20") {
            return format!(
                "Upgrade {img} (OpenSSL 3.0.x) to node:22.20-slim or node:24-slim (OpenSSL 3.5+ with default X25519MLKEM768)."
            );
        }
        if low.starts_with("python:3.10")
            || low.starts_with("python:3.11")
            || low.starts_with("python:3.12")
        {
            return format!(
                "Upgrade {img} base OS from Debian Bookworm (OpenSSL 3.0.x) to python:3.13-trixie / Ubuntu 25.04+ (OpenSSL 3.5+)."
            );
        }
        if low.starts_with("ubuntu:22.04") || low.starts_with("ubuntu:24.04") {
            return format!(
                "Upgrade {img} or install OpenSSL 3.5+ / oqs-provider; Ubuntu <=24.04 ships OpenSSL 3.0.x without RFC 10024 ML-KEM."
            );
        }
        if low.starts_with("golang:1.22") || low.starts_with("golang:1.23") {
            return format!(
                "Upgrade {img} to golang:1.24+ where crypto/tls enables X25519MLKEM768 by default."
            );
        }
        if low.starts_with("alpine:3.18")
            || low.starts_with("alpine:3.19")
            || low.starts_with("alpine:3.20")
        {
            return format!(
                "Upgrade {img} to alpine:3.22+ (OpenSSL 3.5+) to enable RFC 10024 X25519MLKEM768."
            );
        }
    }

    if let Some(ossl) = fp.openssl_version.as_deref() {
        if ossl.starts_with("3.0")
            || ossl.starts_with("3.1")
            || ossl.starts_with("3.2")
            || ossl.starts_with("3.3")
            || ossl.starts_with("3.4")
            || ossl.starts_with("1.")
        {
            return format!(
                "Upgrade linked OpenSSL ({ossl}) to OpenSSL 3.5+ or BoringSSL/AWS-LC to advertise X25519MLKEM768 (0x11EC)."
            );
        }
    }

    if let Some(go) = fp.go_version.as_deref() {
        if go.contains("go1.22") || go.contains("go1.23") {
            return format!(
                "Rebuild Go binary ({go}) with Go 1.24+ so crypto/tls offers X25519MLKEM768 by default."
            );
        }
    }

    "Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11EC) via OpenSSL 3.5+, Go 1.24+, or rustls + aws-lc-rs."
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_specific_upgrade_for_node20_and_golang123() {
        let r1 = suggest_remediation(&RuntimeFingerprint {
            container_image: Some("node:20-slim".into()),
            runtime_lib: Some("openssl-3.0.13".into()),
            openssl_version: Some("3.0.13".into()),
            go_version: None,
        });
        assert!(r1.contains("node:22.20-slim"));
        assert!(r1.contains("OpenSSL 3.5+"));

        let r2 = suggest_remediation(&RuntimeFingerprint {
            container_image: Some("golang:1.23-alpine".into()),
            runtime_lib: Some("go crypto/tls".into()),
            openssl_version: None,
            go_version: Some("go1.23.4".into()),
        });
        assert!(r2.contains("golang:1.24+"));
    }
}
