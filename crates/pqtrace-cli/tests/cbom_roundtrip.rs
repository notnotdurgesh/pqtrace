use std::fs;
use std::process::Command;

#[test]
fn cli_signs_and_verifies_cyclonedx_cbom_and_rejects_tampering() {
    let bin = env!("CARGO_BIN_EXE_pqtrace");
    let dir = std::env::temp_dir().join(format!("pqtrace-cbom-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();

    for (idx, alg) in ["ml-dsa-65", "es384"].iter().enumerate() {
        let cbom_path = dir.join(format!("cbom-{idx}.json"));

        let gen = Command::new(bin)
            .args([
                "demo",
                "--format",
                "cyclonedx",
                "--sign-cbom",
                "--sign-alg",
                alg,
                "--out",
                cbom_path.to_str().unwrap(),
            ])
            .output()
            .expect("failed to execute pqtrace demo");
        assert!(
            gen.status.success(),
            "pqtrace demo failed: {}",
            String::from_utf8_lossy(&gen.stderr)
        );

        let verify = Command::new(bin)
            .args(["verify-cbom", cbom_path.to_str().unwrap(), "--json"])
            .output()
            .expect("failed to execute pqtrace verify-cbom");
        assert_eq!(
            verify.status.code(),
            Some(0),
            "pqtrace verify-cbom failed: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_slice(&verify.stdout).expect("verify-cbom JSON");
        assert_eq!(report["valid"], serde_json::Value::Bool(true));

        let raw = fs::read_to_string(&cbom_path).unwrap();
        let tampered_path = dir.join(format!("cbom-tampered-{idx}.json"));
        fs::write(
            &tampered_path,
            raw.replace("api.openai.com", "tampered.example.com"),
        )
        .unwrap();

        let bad_verify = Command::new(bin)
            .args(["verify-cbom", tampered_path.to_str().unwrap()])
            .output()
            .expect("failed to execute pqtrace verify-cbom on tampered file");
        assert_eq!(
            bad_verify.status.code(),
            Some(1),
            "tampered CBOM should exit 1"
        );
    }

    // Unsigned CBOM must exit 1
    let unsigned_path = dir.join("unsigned.json");
    let gen_unsigned = Command::new(bin)
        .args([
            "demo",
            "--format",
            "cyclonedx",
            "--out",
            unsigned_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(gen_unsigned.status.success());
    let verify_unsigned = Command::new(bin)
        .args(["verify-cbom", unsigned_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify_unsigned.status.code(), Some(1));

    // --sign-key with RFC 9964 seed-only AKP JWK
    let jwk_path = dir.join("akp-key.jwk.json");
    fs::write(
        &jwk_path,
        r#"{"kty":"AKP","alg":"ML-DSA-65","priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
    )
    .unwrap();
    let signed_with_key = dir.join("cbom-key.json");
    let gen_key = Command::new(bin)
        .args([
            "demo",
            "--format",
            "cyclonedx",
            "--sign-cbom",
            "--sign-key",
            jwk_path.to_str().unwrap(),
            "--out",
            signed_with_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gen_key.status.success(),
        "sign-key failed: {}",
        String::from_utf8_lossy(&gen_key.stderr)
    );
    let verify_key = Command::new(bin)
        .args(["verify-cbom", signed_with_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify_key.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}
