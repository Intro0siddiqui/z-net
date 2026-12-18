# z-net Testing Guide

z-net has two primary test suites: the Zig module tests wired into `build.zig`, and the Rust protocol engine tests in `engine/`.

## Prerequisites

- **Zig**: `0.16.0`
- **Rust**: Toolchain supporting `rust-version = "1.99"` (as specified in `engine/Cargo.toml`)

## Running Tests

### Zig Test Suite

Run all Zig module tests wired into `build.zig`:

```bash
zig build test --summary all
```

By default, `zig build test` runs without linking the Rust static library (`libz_net_engine.a`). To link the Rust engine into Zig modules that consume its C ABI, build `engine/` first and pass `-Dznet-link-rust=true`:

```bash
cd engine && cargo build --release --lib && cd ..
zig build test -Dznet-link-rust=true --summary all
```

The `test` step in `build.zig` runs unit tests for:
- `src/comptime_safety.zig`
- `src/z_body_ring.zig`
- `src/z_socket/socket.zig`
- `src/z_network_bridge.zig`
- `src/z_config/validator.zig`
- `src/z_health/checker.zig`
- `src/z_monitoring/dashboard.zig`
- `src/z_compression/compression.zig`
- `src/z_proxy/proxy.zig` and `src/z_proxy/pac.zig`
- `src/z_tls/tls.zig`
- `src/z_webtransport/webtransport.zig`
- `src/z_quic/quic.zig`
- `src/z_policy/policy_tests.zig`
- `src/z_websocket/websocket_protocol.zig`

### Rust Engine Test Suite

Run the `z-net-engine` unit and protocol tests (BoringSSL TLS, HTTP/1.1, HTTP/2, HTTP/3/QUIC, DNS, compression, proxies, auth, WebSocket, WebTransport, and security):

```bash
cd engine && cargo test
```

To also test optional Kerberos/NTLM enterprise authentication (requires system GSSAPI/SSPI headers, e.g. `libkrb5-dev` on Linux):

```bash
cd engine && cargo test --features enterprise-auth
```

## Notes on `tests/`

Standalone files under `tests/` (`protocol_compliance.zig`, `performance_benchmarks.zig`, `security_validation.zig`, `cross_platform.zig`, `load_testing.zig`, `edge_cases.zig`, `cicd_integration.zig`) are legacy/supplementary suites and are not wired into `build.zig`'s `test` step.
