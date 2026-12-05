use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier as _};
use p384::ecdsa::{
    signature::{Signer as _, Verifier as _},
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
};
use p384::pkcs8::DecodePrivateKey;
use p384::{EncodedPoint, SecretKey as P384SecretKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::cyclonedx::CycloneDxBom;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum CbomSigningAlg {
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ES384")]
    Es384,
}

impl CbomSigningAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::Es384 => "ES384",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum BomPublicJwk {
    #[serde(rename = "AKP")]
    Akp {
        alg: String,
        #[serde(rename = "pub")]
        pub_key: String,
    },
    #[serde(rename = "EC")]
    Ec { crv: String, x: String, y: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomSignature {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: BomPublicJwk,
    pub digest: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomVerificationReport {
    pub valid: bool,
    pub spec_version: String,
    pub serial_number: String,
    pub algorithm: String,
    pub key_id: String,
    pub digest: String,
    pub components_count: usize,
}

#[derive(Debug, Error)]
pub enum CbomSignError {
    #[error("invalid CBOM JSON: {0}")]
    InvalidJson(String),
    #[error("document is not a CycloneDX 1.6 CBOM")]
    NotCycloneDx16,
    #[error("CBOM contains no cryptographic signature block")]
    MissingSignature,
    #[error("unsupported or mismatched signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("key type does not match signature algorithm")]
    KeyAlgorithmMismatch,
    #[error("canonical SHA-256 digest mismatch (expected {expected}, got {actual})")]
    DigestMismatch { expected: String, actual: String },
    #[error("cryptographic signature verification failed")]
    InvalidSignature,
    #[error("key or signature encoding error: {0}")]
    CryptoEncoding(String),
}

pub enum CbomKeyPair {
    MlDsa65 {
        pk: Box<ml_dsa_65::PublicKey>,
        sk: Box<ml_dsa_65::PrivateKey>,
    },
    Es384 {
        vk: P384VerifyingKey,
        sk: Box<P384SigningKey>,
    },
}

impl CbomKeyPair {
    pub fn generate(alg: CbomSigningAlg) -> Result<Self, CbomSignError> {
        match alg {
            CbomSigningAlg::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::KG::try_keygen()
                    .map_err(|e| CbomSignError::CryptoEncoding(e.to_string()))?;
                Ok(Self::MlDsa65 {
                    pk: Box::new(pk),
                    sk: Box::new(sk),
                })
            }
            CbomSigningAlg::Es384 => {
                let sk = P384SigningKey::random(&mut OsRng);
                let vk = P384VerifyingKey::from(&sk);
                Ok(Self::Es384 {
                    vk,
                    sk: Box::new(sk),
                })
            }
        }
    }

    pub fn algorithm(&self) -> CbomSigningAlg {
        match self {
            Self::MlDsa65 { .. } => CbomSigningAlg::MlDsa65,
            Self::Es384 { .. } => CbomSigningAlg::Es384,
        }
    }

    pub fn public_jwk(&self) -> Result<BomPublicJwk, CbomSignError> {
        match self {
            Self::MlDsa65 { pk, .. } => {
                let pk_bytes = (*pk).clone().into_bytes();
                Ok(BomPublicJwk::Akp {
                    alg: "ML-DSA-65".to_string(),
                    pub_key: URL_SAFE_NO_PAD.encode(pk_bytes),
                })
            }
            Self::Es384 { vk, .. } => {
                let pt = vk.to_encoded_point(false);
                let x = pt
                    .x()
                    .ok_or_else(|| CbomSignError::CryptoEncoding("missing P-384 x".into()))?;
                let y = pt
                    .y()
                    .ok_or_else(|| CbomSignError::CryptoEncoding("missing P-384 y".into()))?;
                Ok(BomPublicJwk::Ec {
                    crv: "P-384".to_string(),
                    x: URL_SAFE_NO_PAD.encode(x),
                    y: URL_SAFE_NO_PAD.encode(y),
                })
            }
        }
    }

    pub fn key_id(&self) -> Result<String, CbomSignError> {
        jwk_thumbprint(&self.public_jwk()?)
    }

    /// Loads an `ES384` PEM (PKCS#8 or SEC1 EC) or an `ES384`/`ML-DSA-65` JWK/JWKS file.
    pub fn from_file(path: &Path) -> Result<Self, CbomSignError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            CbomSignError::CryptoEncoding(format!("failed to read {}: {e}", path.display()))
        })?;
        Self::from_pem_or_jwk_str(&raw)
    }

    /// Parses a PEM (`PKCS#8` or `SEC1` P-384) or JSON JWK/JWKS private key string.
    pub fn from_pem_or_jwk_str(raw: &str) -> Result<Self, CbomSignError> {
        let trimmed = raw.trim();
        if trimmed.starts_with("-----BEGIN ") {
            if let Ok(sk) = P384SigningKey::from_pkcs8_pem(trimmed) {
                let vk = P384VerifyingKey::from(&sk);
                return Ok(Self::Es384 {
                    vk,
                    sk: Box::new(sk),
                });
            }
            if let Ok(sec) = P384SecretKey::from_sec1_pem(trimmed) {
                let sk = P384SigningKey::from(&sec);
                let vk = P384VerifyingKey::from(&sk);
                return Ok(Self::Es384 {
                    vk,
                    sk: Box::new(sk),
                });
            }
            return Err(CbomSignError::CryptoEncoding(
                "unsupported PEM private key (expected P-384 PKCS#8 or SEC1 PEM)".into(),
            ));
        }

        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| CbomSignError::CryptoEncoding(format!("invalid JWK JSON: {e}")))?;
        let key_obj = if let Some(keys) = val.get("keys").and_then(Value::as_array) {
            keys.iter()
                .find(|k| k.get("priv").is_some() || k.get("d").is_some())
                .ok_or_else(|| {
                    CbomSignError::CryptoEncoding(
                        "JWKS contains no private signing key (missing `priv` or `d`)".into(),
                    )
                })?
        } else {
            &val
        };

        let kty = key_obj
            .get("kty")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match kty {
            "AKP" => {
                let alg = key_obj
                    .get("alg")
                    .and_then(Value::as_str)
                    .unwrap_or("ML-DSA-65");
                if alg != "ML-DSA-65" {
                    return Err(CbomSignError::UnsupportedAlgorithm(alg.to_string()));
                }
                let priv_b64 = key_obj.get("priv").and_then(Value::as_str).ok_or_else(|| {
                    CbomSignError::CryptoEncoding("AKP JWK missing `priv`".into())
                })?;
                let priv_bytes = URL_SAFE_NO_PAD.decode(priv_b64.trim()).map_err(|e| {
                    CbomSignError::CryptoEncoding(format!("AKP priv base64url: {e}"))
                })?;

                if priv_bytes.len() == 32 {
                    let seed: [u8; 32] = priv_bytes.try_into().map_err(|_| {
                        CbomSignError::CryptoEncoding("invalid 32-byte AKP seed".into())
                    })?;
                    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
                    return Ok(Self::MlDsa65 {
                        pk: Box::new(pk),
                        sk: Box::new(sk),
                    });
                }

                let sk_arr: [u8; ml_dsa_65::SK_LEN] = priv_bytes.try_into().map_err(|_| {
                    CbomSignError::CryptoEncoding(
                        "AKP `priv` must be 32-byte RFC 9964 seed or full ML-DSA-65 secret key"
                            .into(),
                    )
                })?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|e| CbomSignError::CryptoEncoding(e.to_string()))?;
                let pub_b64 = key_obj.get("pub").and_then(Value::as_str).ok_or_else(|| {
                    CbomSignError::CryptoEncoding(
                        "AKP JWK with full `priv` must also include `pub`".into(),
                    )
                })?;
                let pub_vec = URL_SAFE_NO_PAD.decode(pub_b64.trim()).map_err(|e| {
                    CbomSignError::CryptoEncoding(format!("AKP pub base64url: {e}"))
                })?;
                let pk_arr: [u8; ml_dsa_65::PK_LEN] = pub_vec.try_into().map_err(|_| {
                    CbomSignError::CryptoEncoding("invalid ML-DSA-65 `pub` length".into())
                })?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| CbomSignError::CryptoEncoding(e.to_string()))?;
                Ok(Self::MlDsa65 {
                    pk: Box::new(pk),
                    sk: Box::new(sk),
                })
            }
            "EC" => {
                let crv = key_obj
                    .get("crv")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if crv != "P-384" {
                    return Err(CbomSignError::CryptoEncoding(format!(
                        "unsupported EC curve '{crv}' (expected P-384)"
                    )));
                }
                let d_b64 = key_obj
                    .get("d")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CbomSignError::CryptoEncoding("EC JWK missing `d`".into()))?;
                let d_bytes = URL_SAFE_NO_PAD
                    .decode(d_b64.trim())
                    .map_err(|e| CbomSignError::CryptoEncoding(format!("EC d base64url: {e}")))?;
                let sk = P384SigningKey::from_slice(&d_bytes).map_err(|e| {
                    CbomSignError::CryptoEncoding(format!("invalid P-384 scalar: {e}"))
                })?;
                let vk = P384VerifyingKey::from(&sk);
                Ok(Self::Es384 {
                    vk,
                    sk: Box::new(sk),
                })
            }
            other => Err(CbomSignError::CryptoEncoding(format!(
                "unsupported JWK kty '{other}'"
            ))),
        }
    }
}

/// Computes RFC 7638 JWK SHA-256 thumbprint for `AKP` and `EC` public keys.
fn jwk_thumbprint(jwk: &BomPublicJwk) -> Result<String, CbomSignError> {
    let canonical = match jwk {
        BomPublicJwk::Akp { alg, pub_key } => serde_json::json!({
            "alg": alg,
            "kty": "AKP",
            "pub": pub_key,
        }),
        BomPublicJwk::Ec { crv, x, y } => serde_json::json!({
            "crv": crv,
            "kty": "EC",
            "x": x,
            "y": y,
        }),
    };
    let bytes = canonical_json_bytes(&canonical)?;
    let digest = Sha256::digest(&bytes);
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_value(v)))
                .collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn canonical_json_bytes(val: &Value) -> Result<Vec<u8>, CbomSignError> {
    let sorted = canonicalize_value(val);
    serde_json::to_vec(&sorted).map_err(|e| CbomSignError::InvalidJson(e.to_string()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the canonical unsigned SHA-256 hex digest of a CycloneDX BOM JSON document
/// (ignoring any existing top-level `"signature"` field and normalizing key order).
pub fn canonical_cbom_sha256(json_str: &str) -> Result<String, CbomSignError> {
    let mut val: Value =
        serde_json::from_str(json_str).map_err(|e| CbomSignError::InvalidJson(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let bytes = canonical_json_bytes(&val)?;
    Ok(hex_encode(&Sha256::digest(&bytes)))
}

/// Signs a [`CycloneDxBom`] in-place using `ES384` or `ML-DSA-65` and attaches `signature`.
pub fn sign_cyclonedx_cbom(
    bom: &mut CycloneDxBom,
    keypair: &CbomKeyPair,
) -> Result<BomSignature, CbomSignError> {
    bom.signature = None;
    let unsigned_val =
        serde_json::to_value(&*bom).map_err(|e| CbomSignError::InvalidJson(e.to_string()))?;
    let canonical_bytes = canonical_json_bytes(&unsigned_val)?;
    let digest = hex_encode(&Sha256::digest(&canonical_bytes));
    let public_key = keypair.public_jwk()?;
    let key_id = jwk_thumbprint(&public_key)?;

    let sig_b64 = match keypair {
        CbomKeyPair::MlDsa65 { sk, .. } => {
            let sig = sk
                .try_sign(&canonical_bytes, b"pqtrace-cbom-1.6")
                .map_err(|e| CbomSignError::CryptoEncoding(e.to_string()))?;
            URL_SAFE_NO_PAD.encode(sig)
        }
        CbomKeyPair::Es384 { sk, .. } => {
            let sig: P384Signature = sk.sign(&canonical_bytes);
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        }
    };

    let signature = BomSignature {
        algorithm: keypair.algorithm().as_str().to_string(),
        key_id,
        public_key,
        digest,
        value: sig_b64,
    };
    bom.signature = Some(signature.clone());
    Ok(signature)
}

/// Signs an already-serialized CycloneDX 1.6 CBOM JSON string and returns pretty JSON with `signature`.
pub fn sign_cbom_json(json_str: &str, keypair: &CbomKeyPair) -> Result<String, CbomSignError> {
    let mut bom: CycloneDxBom =
        serde_json::from_str(json_str).map_err(|e| CbomSignError::InvalidJson(e.to_string()))?;
    if bom.bom_format != "CycloneDX" || bom.spec_version != "1.6" {
        return Err(CbomSignError::NotCycloneDx16);
    }
    sign_cyclonedx_cbom(&mut bom, keypair)?;
    serde_json::to_string_pretty(&bom).map_err(|e| CbomSignError::InvalidJson(e.to_string()))
}

/// Verifies a signed CycloneDX 1.6 CBOM JSON document offline:
/// checks CycloneDX 1.6 headers, canonical SHA-256 digest, key-type <-> algorithm binding,
/// and `ML-DSA-65` or `ES384` signature validity.
pub fn verify_cbom_json(json_str: &str) -> Result<BomVerificationReport, CbomSignError> {
    let mut val: Value =
        serde_json::from_str(json_str).map_err(|e| CbomSignError::InvalidJson(e.to_string()))?;
    let obj = val
        .as_object_mut()
        .ok_or_else(|| CbomSignError::InvalidJson("root must be a JSON object".into()))?;

    let bom_format = obj
        .get("bomFormat")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let spec_version = obj
        .get("specVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if bom_format != "CycloneDX" || spec_version != "1.6" {
        return Err(CbomSignError::NotCycloneDx16);
    }

    let serial_number = obj
        .get("serialNumber")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let components_count = obj
        .get("components")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    let sig_val = obj
        .remove("signature")
        .ok_or(CbomSignError::MissingSignature)?;
    let sig: BomSignature = serde_json::from_value(sig_val)
        .map_err(|e| CbomSignError::InvalidJson(format!("invalid signature object: {e}")))?;

    let canonical_bytes = canonical_json_bytes(&val)?;
    let computed_digest = hex_encode(&Sha256::digest(&canonical_bytes));
    if !constant_time_eq(computed_digest.as_bytes(), sig.digest.as_bytes()) {
        return Err(CbomSignError::DigestMismatch {
            expected: sig.digest,
            actual: computed_digest,
        });
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig.value.trim())
        .map_err(|e| CbomSignError::CryptoEncoding(format!("signature base64url: {e}")))?;

    match sig.algorithm.as_str() {
        "ML-DSA-65" => {
            let BomPublicJwk::Akp { alg, pub_key } = &sig.public_key else {
                return Err(CbomSignError::KeyAlgorithmMismatch);
            };
            if alg != "ML-DSA-65" {
                return Err(CbomSignError::KeyAlgorithmMismatch);
            }
            let pk_vec = URL_SAFE_NO_PAD
                .decode(pub_key.trim())
                .map_err(|e| CbomSignError::CryptoEncoding(format!("AKP pub base64url: {e}")))?;
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_vec.try_into().map_err(|_| {
                CbomSignError::CryptoEncoding("invalid ML-DSA-65 public key length".into())
            })?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| CbomSignError::CryptoEncoding(e.to_string()))?;
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes.try_into().map_err(|_| {
                CbomSignError::CryptoEncoding("invalid ML-DSA-65 signature length".into())
            })?;
            if !pk.verify(&canonical_bytes, &sig_arr, b"pqtrace-cbom-1.6") {
                return Err(CbomSignError::InvalidSignature);
            }
        }
        "ES384" => {
            let BomPublicJwk::Ec { crv, x, y } = &sig.public_key else {
                return Err(CbomSignError::KeyAlgorithmMismatch);
            };
            if crv != "P-384" {
                return Err(CbomSignError::KeyAlgorithmMismatch);
            }
            let xb = URL_SAFE_NO_PAD
                .decode(x.trim())
                .map_err(|e| CbomSignError::CryptoEncoding(format!("EC x base64url: {e}")))?;
            let yb = URL_SAFE_NO_PAD
                .decode(y.trim())
                .map_err(|e| CbomSignError::CryptoEncoding(format!("EC y base64url: {e}")))?;
            if xb.len() != 48 || yb.len() != 48 {
                return Err(CbomSignError::CryptoEncoding(
                    "invalid P-384 coordinate length".into(),
                ));
            }
            let mut x_arr = [0u8; 48];
            let mut y_arr = [0u8; 48];
            x_arr.copy_from_slice(&xb);
            y_arr.copy_from_slice(&yb);
            let pt = EncodedPoint::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
            let vk = P384VerifyingKey::from_encoded_point(&pt).map_err(|e| {
                CbomSignError::CryptoEncoding(format!("invalid P-384 public key point: {e}"))
            })?;
            let p384_sig = P384Signature::from_slice(&sig_bytes)
                .or_else(|_| P384Signature::from_der(&sig_bytes))
                .map_err(|e| CbomSignError::CryptoEncoding(format!("invalid ES384 sig: {e}")))?;
            vk.verify(&canonical_bytes, &p384_sig)
                .map_err(|_| CbomSignError::InvalidSignature)?;
        }
        other => return Err(CbomSignError::UnsupportedAlgorithm(other.to_string())),
    }

    Ok(BomVerificationReport {
        valid: true,
        spec_version,
        serial_number,
        algorithm: sig.algorithm,
        key_id: sig.key_id,
        digest: computed_digest,
        components_count,
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cyclonedx::build_cyclonedx_cbom;
    use pqtrace_core::pcap::TlsSessionObservation;
    use pqtrace_core::pqc::{DowngradeVerdict, PqcPosture};

    fn sample_bom() -> CycloneDxBom {
        build_cyclonedx_cbom(
            &[TlsSessionObservation {
                src_ip: "10.0.0.2".into(),
                src_port: 44100,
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
                cluster: Some("prod".into()),
                namespace: Some("payments".into()),
                pod_name: Some("checkout-7f9b".into()),
                container_id: Some("abc123def456".into()),
            }],
            &[],
        )
    }

    #[test]
    fn signs_and_verifies_ml_dsa_65_and_es384_cboms_and_detects_tampering() {
        for alg in [CbomSigningAlg::MlDsa65, CbomSigningAlg::Es384] {
            let mut bom = sample_bom();
            let kp = CbomKeyPair::generate(alg).unwrap();
            let sig = sign_cyclonedx_cbom(&mut bom, &kp).unwrap();
            assert_eq!(sig.algorithm, alg.as_str());
            assert_eq!(sig.digest.len(), 64);

            let json = serde_json::to_string_pretty(&bom).unwrap();
            let report = verify_cbom_json(&json).unwrap();
            assert!(report.valid);
            assert_eq!(report.algorithm, alg.as_str());
            assert_eq!(report.digest, sig.digest);

            // Tampering with SNI must fail digest/signature verification
            let tampered = json.replace("api.openai.com", "evil.example.com");
            let err = verify_cbom_json(&tampered).unwrap_err();
            assert!(matches!(err, CbomSignError::DigestMismatch { .. }));
        }
    }

    #[test]
    fn rejects_algorithm_confusion_between_akp_and_ec() {
        let mut bom = sample_bom();
        let kp = CbomKeyPair::generate(CbomSigningAlg::Es384).unwrap();
        sign_cyclonedx_cbom(&mut bom, &kp).unwrap();
        let mut val = serde_json::to_value(&bom).unwrap();
        val["signature"]["algorithm"] = Value::String("ML-DSA-65".into());
        let bad_json = serde_json::to_string(&val).unwrap();
        let err = verify_cbom_json(&bad_json).unwrap_err();
        assert!(matches!(err, CbomSignError::KeyAlgorithmMismatch));
    }

    #[test]
    fn loads_rfc9964_akp_seed_jwk_and_p384_pkcs8_pem_signing_keys() {
        use p384::pkcs8::{EncodePrivateKey, LineEnding};

        // 1. RFC 9964 32-byte seed-only AKP JWK
        let seed_b64 = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let akp_jwk = serde_json::json!({
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "priv": seed_b64,
        })
        .to_string();
        let kp_akp = CbomKeyPair::from_pem_or_jwk_str(&akp_jwk).unwrap();
        let mut bom1 = sample_bom();
        sign_cyclonedx_cbom(&mut bom1, &kp_akp).unwrap();
        let rep1 = verify_cbom_json(&serde_json::to_string(&bom1).unwrap()).unwrap();
        assert_eq!(rep1.algorithm, "ML-DSA-65");

        // 2. P-384 PKCS#8 PEM
        let ec_sk = P384SigningKey::random(&mut OsRng);
        let pem = ec_sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let kp_pem = CbomKeyPair::from_pem_or_jwk_str(pem.as_str()).unwrap();
        let mut bom2 = sample_bom();
        sign_cyclonedx_cbom(&mut bom2, &kp_pem).unwrap();
        let rep2 = verify_cbom_json(&serde_json::to_string(&bom2).unwrap()).unwrap();
        assert_eq!(rep2.algorithm, "ES384");
    }
}
