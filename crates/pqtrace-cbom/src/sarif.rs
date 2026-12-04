use pqtrace_core::http_auth::{AuthFinding, AuthPosture};
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_core::pqc::DowngradeVerdict;
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReport {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: &'static str,
    pub version: &'static str,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRule {
    pub id: &'static str,
    pub short_description: SarifMessage,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: &'static str,
    pub level: &'static str,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
}

#[derive(Debug, Serialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
}

#[derive(Debug, Serialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

pub fn build_sarif_report(
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) -> SarifReport {
    let mut results = Vec::new();

    for sess in tls_sessions {
        let artifact_uri = sess
            .container_image
            .clone()
            .unwrap_or_else(|| format!("tls://{}:{}", sess.sni, sess.dst_port));

        match sess.verdict {
            DowngradeVerdict::SilentClientDowngrade => {
                let rem = sess
                    .remediation
                    .clone()
                    .unwrap_or_else(|| "Upgrade TLS runtime to OpenSSL 3.5+ / Go 1.24+".into());
                results.push(SarifResult {
                    rule_id: "PQTRACE-001",
                    level: "error",
                    message: SarifMessage {
                        text: format!(
                            "SILENT_CLIENT_DOWNGRADE to {} ({}): client negotiated {}, while remote supports X25519MLKEM768. Fix: {}",
                            sess.sni, sess.dst_port, sess.negotiated_group_name, rem
                        ),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation { uri: artifact_uri.clone() },
                        },
                    }],
                });
            }
            DowngradeVerdict::Priority1EccExit => {
                results.push(SarifResult {
                    rule_id: "PQTRACE-002",
                    level: "warning",
                    message: SarifMessage {
                        text: format!(
                            "NSA PP-26-4956 Priority #1 ECC exit target ({}) negotiated to {}:{}",
                            sess.negotiated_group_name, sess.sni, sess.dst_port
                        ),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: artifact_uri.clone(),
                            },
                        },
                    }],
                });
            }
            DowngradeVerdict::LegacyClassical => {
                results.push(SarifResult {
                    rule_id: "PQTRACE-003",
                    level: "warning",
                    message: SarifMessage {
                        text: format!(
                            "Legacy classical key exchange ({}) negotiated to {}:{}",
                            sess.negotiated_group_name, sess.sni, sess.dst_port
                        ),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: artifact_uri.clone(),
                            },
                        },
                    }],
                });
            }
            DowngradeVerdict::EchOuterSniOnly => {
                results.push(SarifResult {
                    rule_id: "PQTRACE-006",
                    level: "note",
                    message: SarifMessage {
                        text: format!(
                            "Encrypted Client Hello (0xfe0d) detected; SNI '{}' is an outer cover domain.",
                            sess.sni
                        ),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation { uri: artifact_uri.clone() },
                        },
                    }],
                });
            }
            DowngradeVerdict::QuantumSafe => {}
        }

        if sess.exceeds_single_mss {
            results.push(SarifResult {
                rule_id: "PQTRACE-005",
                level: "note",
                message: SarifMessage {
                    text: format!(
                        "TLS handshake to {} ({}B ClientHello / {}B ServerHello) exceeds 1460B single TCP MSS; monitor middlebox MTU fragmentation.",
                        sess.sni, sess.client_hello_bytes, sess.server_hello_bytes
                    ),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation { uri: artifact_uri },
                    },
                }],
            });
        }
    }

    for auth in auth_findings {
        if auth.posture == AuthPosture::QuantumVulnerable {
            results.push(SarifResult {
                rule_id: "PQTRACE-004",
                level: "warning",
                message: SarifMessage {
                    text: format!(
                        "Quantum-vulnerable {} JWT ({}) observed on {} — migrate to ML-DSA-65 (RFC 9964) using @pqtrace/jwt-bridge or pqtrace-jwt.",
                        auth.protocol,
                        auth.algorithm,
                        auth.host.as_deref().unwrap_or("unknown-host")
                    ),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: auth.host.clone().unwrap_or_else(|| "auth-header".into()),
                        },
                    },
                }],
            });
        }
    }

    SarifReport {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "pqtrace",
                    version: env!("CARGO_PKG_VERSION"),
                    rules: vec![
                        SarifRule {
                            id: "PQTRACE-001",
                            short_description: SarifMessage {
                                text: "Silent PQC client downgrade detected".into(),
                            },
                        },
                        SarifRule {
                            id: "PQTRACE-002",
                            short_description: SarifMessage {
                                text: "NSA PP-26-4956 Priority #1 ECC key exchange".into(),
                            },
                        },
                        SarifRule {
                            id: "PQTRACE-003",
                            short_description: SarifMessage {
                                text: "Legacy classical TLS key exchange".into(),
                            },
                        },
                        SarifRule {
                            id: "PQTRACE-004",
                            short_description: SarifMessage {
                                text: "Quantum-vulnerable JWT auth signature algorithm".into(),
                            },
                        },
                        SarifRule {
                            id: "PQTRACE-005",
                            short_description: SarifMessage {
                                text: "PQC TLS handshake exceeds single TCP MSS".into(),
                            },
                        },
                        SarifRule {
                            id: "PQTRACE-006",
                            short_description: SarifMessage {
                                text: "Encrypted Client Hello outer SNI detected".into(),
                            },
                        },
                    ],
                },
            },
            results,
        }],
    }
}
