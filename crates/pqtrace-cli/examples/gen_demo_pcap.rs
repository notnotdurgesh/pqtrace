use std::fs;
use std::net::Ipv4Addr;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use pqtrace_core::http_auth::build_h2_headers_frame;
use pqtrace_core::pcap::build_synthetic_pcap;
use pqtrace_core::tls::{build_tls13_client_hello_record, build_tls13_server_hello_record};

fn main() {
    let c1 = Ipv4Addr::new(172, 17, 0, 10);
    let c2 = Ipv4Addr::new(172, 17, 0, 11);
    let c3 = Ipv4Addr::new(172, 17, 0, 12);
    let c4 = Ipv4Addr::new(172, 17, 0, 13);

    let s_openai = Ipv4Addr::new(104, 18, 7, 192);
    let s_gemini = Ipv4Addr::new(142, 250, 185, 202);
    let s_anth = Ipv4Addr::new(160, 79, 104, 10);
    let s_cf = Ipv4Addr::new(104, 16, 132, 229);

    // 1. node:20-slim -> api.openai.com (silent downgrade to X25519)
    let ch1 = build_tls13_client_hello_record(
        "api.openai.com",
        &[0x001d, 0x0017],
        &[(0x001d, 32)],
        false,
    );
    let sh1 = build_tls13_server_hello_record(0x001d, 32, false);

    // 2. python:3.12-slim -> generativelanguage.googleapis.com (downgrade to P-256)
    let ch2 = build_tls13_client_hello_record(
        "generativelanguage.googleapis.com",
        &[0x0017, 0x0018],
        &[(0x0017, 65)],
        false,
    );
    let sh2 = build_tls13_server_hello_record(0x0017, 65, false);

    // 3. node:22.20-slim -> api.anthropic.com (out-of-order 2-segment X25519MLKEM768)
    let ch3 = build_tls13_client_hello_record(
        "api.anthropic.com",
        &[0x11ec, 0x001d, 0x0017],
        &[(0x11ec, 1216), (0x001d, 32)],
        false,
    );
    let (ch3_a, ch3_b) = ch3.split_at(1100);
    let sh3 = build_tls13_server_hello_record(0x11ec, 1120, false);

    // 4. ECH outer SNI cloudflare-ech.com
    let ch4 =
        build_tls13_client_hello_record("cloudflare-ech.com", &[0x001d], &[(0x001d, 32)], true);
    let sh4 = build_tls13_server_hello_record(0x001d, 32, false);

    // 5. HTTP/1.1 ES256 JWT + GitHub webhook
    let jwt_es256 = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"auth-v1"}"#);
    let http1_req = format!(
        "POST /v1/events HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer {jwt_es256}.eyJzdWIiOiJ1c2VyIn0.c2ln\r\nX-Hub-Signature-256: sha256=abcdef\r\n\r\n"
    );

    // 6. HTTP/2 ML-DSA-65 JWT + Stripe webhook
    let jwt_mldsa = URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-65","kid":"pq-2026"}"#);
    let mut h2_req = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    h2_req.extend_from_slice(&build_h2_headers_frame(&[
        (":authority", "auth.internal.svc"),
        (
            "authorization",
            &format!("Bearer {jwt_mldsa}.eyJzdWIiOiJzdmMifQ.c2ln"),
        ),
        ("stripe-signature", "t=1700000000,v1=deadbeef"),
    ]));

    let pcap = build_synthetic_pcap(&[
        (c1, 41001, s_openai, 443, 1000, 0x02, &[]),
        (c1, 41001, s_openai, 443, 1001, 0x18, &ch1),
        (s_openai, 443, c1, 41001, 2001, 0x18, &sh1),
        (c2, 41002, s_gemini, 443, 3000, 0x02, &[]),
        (c2, 41002, s_gemini, 443, 3001, 0x18, &ch2),
        (s_gemini, 443, c2, 41002, 4001, 0x18, &sh2),
        (c3, 41003, s_anth, 443, 5000, 0x02, &[]),
        (c3, 41003, s_anth, 443, 5001 + 1100, 0x18, ch3_b),
        (c3, 41003, s_anth, 443, 5001, 0x18, ch3_a),
        (s_anth, 443, c3, 41003, 6001, 0x18, &sh3),
        (c4, 41004, s_cf, 443, 7000, 0x02, &[]),
        (c4, 41004, s_cf, 443, 7001, 0x18, &ch4),
        (s_cf, 443, c4, 41004, 8001, 0x18, &sh4),
        (c1, 42001, s_openai, 80, 9001, 0x18, http1_req.as_bytes()),
        (c3, 42002, s_anth, 8080, 9501, 0x18, &h2_req),
    ]);

    fs::create_dir_all("crates/pqtrace-cli/fixtures").unwrap();
    fs::write("crates/pqtrace-cli/fixtures/demo_capture.pcap", &pcap).unwrap();
    println!(
        "generated crates/pqtrace-cli/fixtures/demo_capture.pcap ({} bytes)",
        pcap.len()
    );
}
