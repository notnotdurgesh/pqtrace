use std::collections::BTreeMap;

use chrono::Utc;
use pqtrace_core::http_auth::{AuthFinding, AuthKind, AuthPosture};
use pqtrace_core::pcap::TlsSessionObservation;
use pqtrace_core::pqc::{classical_security_bits, nist_quantum_security_level};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::signing::BomSignature;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub version: u32,
    pub metadata: BomMetadata,
    pub components: Vec<BomComponent>,
    pub dependencies: Vec<BomDependency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BomSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomMetadata {
    pub timestamp: String,
    pub tools: Vec<BomTool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    pub crypto_properties: CryptoProperties,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<BomProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProperties {
    pub asset_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<AlgorithmProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlgorithmProperties {
    pub primitive: String,
    pub parameter_set: String,
    pub crypto_functions: Vec<String>,
    pub classical_security_level: u16,
    pub nist_quantum_security_level: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolProperties {
    #[serde(rename = "type")]
    pub protocol_type: String,
    pub version: String,
    pub cipher_suites: Vec<ProtocolCipherSuite>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolCipherSuite {
    pub name: String,
    pub algorithms: Vec<AlgoRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgoRef {
    #[serde(rename = "ref")]
    pub ref_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomDependency {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub depends_on: Vec<String>,
}

/// Generates a CycloneDX 1.6 CBOM JSON model (`specVersion: "1.6"`, `bom-1.6.schema.json`).
pub fn build_cyclonedx_cbom(
    tls_sessions: &[TlsSessionObservation],
    auth_findings: &[AuthFinding],
) -> CycloneDxBom {
    let mut components = Vec::new();
    let mut algo_refs: BTreeMap<String, BomComponent> = BTreeMap::new();
    let mut dependencies = Vec::new();

    for (idx, sess) in tls_sessions.iter().enumerate() {
        let algo_ref = format!("crypto-kex-{:#06x}", sess.negotiated_group_id);
        algo_refs
            .entry(algo_ref.clone())
            .or_insert_with(|| BomComponent {
                component_type: "cryptographic-asset".into(),
                bom_ref: algo_ref.clone(),
                name: sess.negotiated_group_name.clone(),
                crypto_properties: CryptoProperties {
                    asset_type: "algorithm".into(),
                    algorithm_properties: Some(AlgorithmProperties {
                        primitive: if sess.negotiated_group_id >= 0x0200 {
                            "kem".into()
                        } else {
                            "key-agreement".into()
                        },
                        parameter_set: sess.negotiated_group_name.clone(),
                        crypto_functions: vec!["keygen".into(), "encapsulate".into()],
                        classical_security_level: classical_security_bits(sess.negotiated_group_id),
                        nist_quantum_security_level: nist_quantum_security_level(
                            sess.negotiated_group_id,
                        ),
                    }),
                    protocol_properties: None,
                    oid: None,
                },
                properties: vec![],
            });

        let proto_ref = format!("crypto-tls-{}-{}", idx, sess.sni);
        let ver_str = match sess.negotiated_version {
            0x0304 => "1.3".to_string(),
            0x0303 => "1.2".to_string(),
            _ => "1.3".to_string(),
        };

        let mut props = vec![
            BomProperty {
                name: "pqtrace:sni".into(),
                value: sess.sni.clone(),
            },
            BomProperty {
                name: "pqtrace:verdict".into(),
                value: format!("{:?}", sess.verdict),
            },
            BomProperty {
                name: "pqtrace:ech_detected".into(),
                value: sess.ech_detected.to_string(),
            },
            BomProperty {
                name: "pqtrace:exceeds_single_mss".into(),
                value: sess.exceeds_single_mss.to_string(),
            },
        ];
        if let Some(img) = &sess.container_image {
            props.push(BomProperty {
                name: "pqtrace:container_image".into(),
                value: img.clone(),
            });
        }
        if let Some(lib) = &sess.runtime_lib {
            props.push(BomProperty {
                name: "pqtrace:runtime_lib".into(),
                value: lib.clone(),
            });
        }
        if let Some(cl) = &sess.cluster {
            props.push(BomProperty {
                name: "pqtrace:cluster".into(),
                value: cl.clone(),
            });
        }
        if let Some(ns) = &sess.namespace {
            props.push(BomProperty {
                name: "pqtrace:namespace".into(),
                value: ns.clone(),
            });
        }
        if let Some(pod) = &sess.pod_name {
            props.push(BomProperty {
                name: "pqtrace:pod_name".into(),
                value: pod.clone(),
            });
        }
        if let Some(cid) = &sess.container_id {
            props.push(BomProperty {
                name: "pqtrace:container_id".into(),
                value: cid.clone(),
            });
        }
        if let Some(rem) = &sess.remediation {
            props.push(BomProperty {
                name: "pqtrace:remediation".into(),
                value: rem.clone(),
            });
        }

        components.push(BomComponent {
            component_type: "cryptographic-asset".into(),
            bom_ref: proto_ref.clone(),
            name: format!("TLS {} -> {}:{}", ver_str, sess.sni, sess.dst_port),
            crypto_properties: CryptoProperties {
                asset_type: "protocol".into(),
                algorithm_properties: None,
                protocol_properties: Some(ProtocolProperties {
                    protocol_type: "tls".into(),
                    version: ver_str,
                    cipher_suites: vec![ProtocolCipherSuite {
                        name: format!("KeyExchange:{}", sess.negotiated_group_name),
                        algorithms: vec![AlgoRef {
                            ref_id: algo_ref.clone(),
                        }],
                    }],
                }),
                oid: None,
            },
            properties: props,
        });

        dependencies.push(BomDependency {
            ref_id: proto_ref,
            depends_on: vec![algo_ref],
        });
    }

    for (idx, auth) in auth_findings.iter().enumerate() {
        let pq_lvl = match auth.algorithm.as_str() {
            "ML-DSA-44" => 2,
            "ML-DSA-65" => 3,
            "ML-DSA-87" => 5,
            "HMAC-SHA256" | "HS256" => 1,
            _ => 0,
        };
        let primitive = match auth.kind {
            AuthKind::JwtBearer => "signature",
            AuthKind::WebhookHmac => "mac",
        };
        let bom_ref = format!("crypto-auth-{}-{}", idx, auth.algorithm);
        let mut auth_props = vec![
            BomProperty {
                name: "pqtrace:auth_posture".into(),
                value: format!("{:?}", auth.posture),
            },
            BomProperty {
                name: "pqtrace:suppressed_safe".into(),
                value: auth.suppressed_safe.to_string(),
            },
        ];
        if let Some(cl) = &auth.cluster {
            auth_props.push(BomProperty {
                name: "pqtrace:cluster".into(),
                value: cl.clone(),
            });
        }
        if let Some(ns) = &auth.namespace {
            auth_props.push(BomProperty {
                name: "pqtrace:namespace".into(),
                value: ns.clone(),
            });
        }
        components.push(BomComponent {
            component_type: "cryptographic-asset".into(),
            bom_ref,
            name: format!("{} ({})", auth.algorithm, auth.protocol),
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".into(),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: primitive.into(),
                    parameter_set: auth.algorithm.clone(),
                    crypto_functions: if auth.kind == AuthKind::JwtBearer {
                        vec!["sign".into(), "verify".into()]
                    } else {
                        vec!["tag".into(), "verify".into()]
                    },
                    classical_security_level: if auth.posture == AuthPosture::SafeSymmetric {
                        256
                    } else {
                        128
                    },
                    nist_quantum_security_level: pq_lvl,
                }),
                protocol_properties: None,
                oid: None,
            },
            properties: auth_props,
        });
    }

    let mut all_components: Vec<BomComponent> = algo_refs.into_values().collect();
    all_components.extend(components);

    CycloneDxBom {
        schema: "http://cyclonedx.org/schema/bom-1.6.schema.json".into(),
        bom_format: "CycloneDX".into(),
        spec_version: "1.6".into(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: BomMetadata {
            timestamp: Utc::now().to_rfc3339(),
            tools: vec![BomTool {
                vendor: "pqtrace".into(),
                name: "pqtrace".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            }],
        },
        components: all_components,
        dependencies,
        signature: None,
    }
}
