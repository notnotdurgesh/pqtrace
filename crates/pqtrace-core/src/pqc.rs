use serde::{Deserialize, Serialize};

/// Standard TCP MSS over 1500-byte Ethernet MTU.
pub const STANDARD_TCP_MSS: usize = 1460;

/// Quantum posture classification aligned with NSA PP-26-4956 (Dec 2, 2026) and RFC 10024.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcPosture {
    /// RFC 10024 hybrid PQ/T key exchange (e.g. X25519MLKEM768 `0x11EC`).
    HybridPostQuantum,
    /// Pure NIST FIPS 203 ML-KEM key exchange (`0x0200..0x0202`).
    PurePostQuantum,
    /// NSA PP-26-4956 Exit Priority #1: 256-bit curves (X25519 `0x001D`, secp256r1/P-256 `0x0017`).
    Priority1EccExit,
    /// Legacy classical key exchange (P-384, P-521, FFDHE, RSA, TLS 1.2).
    LegacyClassical,
}

/// High-level security verdict for a single observed TLS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DowngradeVerdict {
    /// Endpoint negotiated hybrid or pure PQC.
    QuantumSafe,
    /// Client negotiated classical ECC/RSA while remote SNI supports PQC.
    SilentClientDowngrade,
    /// Client negotiated NSA PP-26-4956 Priority #1 ECC (remote PQC support absent/unknown).
    Priority1EccExit,
    /// Negotiated legacy classical / TLS 1.2.
    LegacyClassical,
    /// Encrypted Client Hello (0xfe0d) detected; outer SNI is a cover domain.
    EchOuterSniOnly,
}

/// Classify an IANA TLS NamedGroup codepoint into its PQC posture.
pub fn classify_named_group(group_id: u16) -> PqcPosture {
    match group_id {
        0x11eb..=0x11ed => PqcPosture::HybridPostQuantum,
        0x0200..=0x0202 => PqcPosture::PurePostQuantum,
        0x001d | 0x0017 => PqcPosture::Priority1EccExit,
        _ => PqcPosture::LegacyClassical,
    }
}

/// Human-readable canonical IANA name for a NamedGroup codepoint.
pub fn named_group_name(group_id: u16) -> &'static str {
    match group_id {
        0x11ec => "X25519MLKEM768",
        0x11eb => "SecP256r1MLKEM768",
        0x11ed => "SecP384r1MLKEM1024",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x001d => "X25519",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x6399 => "X25519Kyber768Draft00",
        _ => "UnknownGroup",
    }
}

/// Approximate NIST post-quantum security category (0 = classical only, 1/3/5 = NIST PQ level).
pub fn nist_quantum_security_level(group_id: u16) -> u8 {
    match group_id {
        0x11ed | 0x0202 => 5,
        0x11ec | 0x11eb | 0x0201 => 3,
        0x0200 => 1,
        _ => 0,
    }
}

/// Approximate classical security strength in bits.
pub fn classical_security_bits(group_id: u16) -> u16 {
    match group_id {
        0x11ed | 0x0018 => 192,
        0x0019 => 256,
        0x11ec | 0x11eb | 0x001d | 0x0017 => 128,
        0x0200..=0x0202 => 128,
        0x0100 => 112,
        0x0101 => 128,
        0x0102 => 150,
        _ => 112,
    }
}

/// Human-readable NSA PP-26-4956 priority label.
pub fn nsa_priority_label(posture: PqcPosture) -> &'static str {
    match posture {
        PqcPosture::HybridPostQuantum | PqcPosture::PurePostQuantum => "COMPLIANT",
        PqcPosture::Priority1EccExit => "NSA PP-26-4956 EXIT PRIORITY #1",
        PqcPosture::LegacyClassical => "LEGACY CLASSICAL",
    }
}

/// Compute verdict from observed posture, ECH status, and optional active probe confirmation.
pub fn compute_verdict(
    posture: PqcPosture,
    ech_detected: bool,
    remote_supports_pqc: Option<bool>,
) -> DowngradeVerdict {
    match posture {
        PqcPosture::HybridPostQuantum | PqcPosture::PurePostQuantum => {
            DowngradeVerdict::QuantumSafe
        }
        PqcPosture::Priority1EccExit => {
            if remote_supports_pqc == Some(true) {
                DowngradeVerdict::SilentClientDowngrade
            } else if ech_detected {
                DowngradeVerdict::EchOuterSniOnly
            } else {
                DowngradeVerdict::Priority1EccExit
            }
        }
        PqcPosture::LegacyClassical => {
            if remote_supports_pqc == Some(true) {
                DowngradeVerdict::SilentClientDowngrade
            } else if ech_detected {
                DowngradeVerdict::EchOuterSniOnly
            } else {
                DowngradeVerdict::LegacyClassical
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_rfc10024_and_nsa_priority1_groups() {
        assert_eq!(classify_named_group(0x11ec), PqcPosture::HybridPostQuantum);
        assert_eq!(classify_named_group(0x11eb), PqcPosture::HybridPostQuantum);
        assert_eq!(classify_named_group(0x11ed), PqcPostQuantumOrHybrid());
        assert_eq!(classify_named_group(0x0201), PqcPosture::PurePostQuantum);
        assert_eq!(classify_named_group(0x001d), PqcPosture::Priority1EccExit);
        assert_eq!(classify_named_group(0x0017), PqcPosture::Priority1EccExit);
        assert_eq!(classify_named_group(0x0018), PqcPosture::LegacyClassical);
    }

    #[allow(non_snake_case)]
    fn PqcPostQuantumOrHybrid() -> PqcPosture {
        PqcPosture::HybridPostQuantum
    }

    #[test]
    fn silent_downgrade_verdict_triggers_when_remote_supports_pqc() {
        assert_eq!(
            compute_verdict(PqcPosture::Priority1EccExit, false, Some(true)),
            DowngradeVerdict::SilentClientDowngrade
        );
        assert_eq!(
            compute_verdict(PqcPosture::Priority1EccExit, true, None),
            DowngradeVerdict::EchOuterSniOnly
        );
        assert_eq!(
            compute_verdict(PqcPosture::HybridPostQuantum, false, Some(true)),
            DowngradeVerdict::QuantumSafe
        );
    }
}
