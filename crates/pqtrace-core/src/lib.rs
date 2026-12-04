pub mod http_auth;
pub mod pcap;
pub mod pqc;
pub mod reassembly;
pub mod remediation;
pub mod tls;

pub use http_auth::{AuthFinding, AuthKind, AuthPosture, inspect_http_payload};
pub use pcap::{PcapAnalysisResult, TlsSessionObservation, analyze_pcap_bytes};
pub use pqc::{
    DowngradeVerdict, PqcPosture, classify_named_group, named_group_name,
    nist_quantum_security_level, nsa_priority_label,
};
pub use reassembly::{FlowKey, TcpHandshakeReassembler, TcpSegment};
pub use remediation::{RuntimeFingerprint, suggest_remediation};
pub use tls::{
    ClientHelloInfo, HandshakeParseOutcome, ServerHelloInfo, parse_client_hello,
    parse_server_hello, parse_server_key_exchange_ec_curve, parse_tls_records_from_stream,
};
