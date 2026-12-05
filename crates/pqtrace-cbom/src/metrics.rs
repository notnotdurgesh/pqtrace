use std::fmt::Write;

use pqtrace_core::http_auth::AuthFinding;
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_core::pqc::DowngradeVerdict;

/// Exports Prometheus text exposition format metrics for fleet monitoring.
pub fn export_prometheus_metrics(
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP pqtrace_tls_handshakes_total Total observed TLS handshakes by posture and verdict"
    );
    let _ = writeln!(out, "# TYPE pqtrace_tls_handshakes_total counter");

    for sess in tls_sessions {
        let _ = writeln!(
            out,
            "pqtrace_tls_handshakes_total{{sni=\"{}\",group=\"{}\",verdict=\"{:?}\"}} 1",
            sess.sni, sess.negotiated_group_name, sess.verdict
        );
        if sess.verdict == DowngradeVerdict::SilentClientDowngrade {
            let _ = writeln!(
                out,
                "pqtrace_silent_downgrades_total{{sni=\"{}\",image=\"{}\"}} 1",
                sess.sni,
                sess.container_image.as_deref().unwrap_or("host")
            );
        }
        if sess.exceeds_single_mss {
            let _ = writeln!(
                out,
                "pqtrace_handshake_mtu_bloat_total{{sni=\"{}\"}} 1",
                sess.sni
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP pqtrace_auth_headers_total Observed authentication headers by algorithm and posture"
    );
    let _ = writeln!(out, "# TYPE pqtrace_auth_headers_total counter");
    for auth in auth_findings {
        let _ = writeln!(
            out,
            "pqtrace_auth_headers_total{{protocol=\"{}\",alg=\"{}\",posture=\"{:?}\",suppressed=\"{}\"}} 1",
            auth.protocol, auth.algorithm, auth.posture, auth.suppressed_safe
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cyclonedx::build_cyclonedx_cbom;
    use crate::sarif::build_sarif_report;
    use pqtrace_core::http_auth::{AuthKind, AuthPosture};
    use pqtrace_core::pqc::PqcPosture;

    #[test]
    fn generates_valid_cyclonedx_1_6_sarif_and_prometheus() {
        let sessions = vec![TlsSessionObservation {
            src_ip: "172.17.0.2".into(),
            src_port: 40001,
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
            cluster: None,
            namespace: None,
            pod_name: None,
            container_id: None,
        }];
        let auths = vec![AuthFinding {
            protocol: "http/2".into(),
            host: Some("api.openai.com".into()),
            kind: AuthKind::WebhookHmac,
            algorithm: "HMAC-SHA256".into(),
            key_id: None,
            posture: AuthPosture::SafeSymmetric,
            suppressed_safe: true,
            note: "suppressed".into(),
            cluster: None,
            namespace: None,
        }];

        let cbom = build_cyclonedx_cbom(&sessions, &auths);
        assert_eq!(cbom.spec_version, "1.6");
        assert_eq!(cbom.bom_format, "CycloneDX");
        assert!(!cbom.components.is_empty());

        let sarif = build_sarif_report(&sessions, &auths);
        assert_eq!(sarif.version, "2.1.0");
        assert_eq!(sarif.runs[0].results[0].rule_id, "PQTRACE-001");

        let prom = export_prometheus_metrics(&sessions, &auths);
        assert!(prom.contains("pqtrace_silent_downgrades_total"));
    }
}
