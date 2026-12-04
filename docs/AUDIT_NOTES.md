# Engineering Audit Notes (`pqtrace`)

This document records the concrete technical audit findings identified during initial system design and the mandatory engineering mitigations implemented in the codebase.

| # | Audit Finding | Failure Mode If Ignored | Mandatory Mitigation Implemented |
|---|---|---|---|
| 1 | **PQC `ClientHello` exceeds 1,460B TCP MSS** | `X25519MLKEM768` (~1,176B share) pushes `ClientHello` across 2+ TCP segments. Naive 1-packet parsers truncate and miss every PQC handshake. | Sequence-aware `TcpHandshakeReassembler` (`ISN + 1`, TFO support, out-of-order & duplicate handling, 16 KiB/flow cap) in `pqtrace-core::reassembly`. |
| 2 | **Asymmetric TLS 1.3 `key_share` + HRR + ECH** | `ClientHello` has a 2-byte vector length prefix; `ServerHello` has none; `HelloRetryRequest` has only a 2-byte group; ECH (`0xfe0d`) hides real inner SNI behind cover domains. | Dedicated `parse_client_key_share`, `parse_server_key_share`, `parse_hrr_key_share`, HRR magic random detection, and `ech_detected` flagging in `pqtrace-core::tls`. |
| 3 | **Nonlinear Linux `sk_buff` under GRO/TSO** | Direct `data`/`data_end` pointer reads in Aya `tc` classifiers drop paged PQC `ClientHello` fragments. | `ctx.load_bytes()` (`bpf_skb_load_bytes`) into `PerCpuArray<[u8; 2048]>` in `crates/pqtrace-ebpf/src/main.rs`. |
| 4 | **C/CMake/NASM friction for `aws-lc-sys` on Windows** | Requiring `aws-lc-sys` by default breaks `cargo build` on Windows/minimal CI runners lacking CMake/NASM. | Default zero-C-dep pure-Rust RFC 10024 wire prober in `pqtrace-probe` (`full-tls` feature gates `rustls-aws-lc-rs`). |
| 5 | **HTTP/2 (`h2`) Multiplexed Auth Traffic** | Modern microservices (`node`, `go`, `grpc`) speak HTTP/2, not plaintext HTTP/1.1 ASCII headers. | Both HTTP/1.1 and HTTP/2 `HEADERS` (`0x01`) + HPACK (with Huffman decoding) supported in `pqtrace-core::http_auth`. |
| 6 | **Windows Docker Desktop eBPF Limitation** | Host eBPF cannot attach directly on Windows/macOS Docker Desktop hosts. | `pqtrace docker-audit` attaches a `--network container:<id>` capture sidecar writing `.pcap` to a shared volume parsed via `pqtrace-core::pcap`, plus `--matrix <toml>`. |
| 7 | **Zero-Friction Evaluation (`pqtrace demo`)** | Requiring root + live traffic or external fixtures blocks immediate evaluation. | Embedded `include_bytes!` synthetic `.pcap` fixtures in `pqtrace-cli` powering offline `pqtrace demo`. |
| 8 | **Fleet Aggregation Gap** | CLI alone lacks multi-node aggregation & fleet CBOM endpoint. | `crates/pqtrace-server` Axum + SQLite (`POST /v1/telemetry`, `GET /v1/cbom`, `GET /v1/findings`). |
