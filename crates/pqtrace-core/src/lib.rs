pub mod http_auth;
pub mod pcap;
pub mod pqc;
pub mod reassembly;
pub mod remediation;
pub mod tls;

pub use http_auth::{inspect_http_payload, AuthFinding, AuthKind, AuthPosture};
pub use pcap::{analyze_pcap_bytes, PcapAnalysisResult, TlsSessionObservation};
pub use pqc::{
    classify_named_group, named_group_name, nist_quantum_security_level, nsa_priority_label,
    DowngradeVerdict, PqcPosture,
};
pub use reassembly::{FlowKey, TcpHandshakeReassembler, TcpSegment};
pub use remediation::{suggest_remediation, RuntimeFingerprint};
pub use tls::{
    parse_client_hello, parse_server_hello, parse_server_key_exchange_ec_curve,
    parse_tls_records_from_stream, ClientHelloInfo, HandshakeParseOutcome, ServerHelloInfo,
};
