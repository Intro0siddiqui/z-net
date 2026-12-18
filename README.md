# z-net

A hybrid **Zig + Rust** networking stack designed for modern browsers and high-performance applications.

## Architecture

z-net pairs a **Rust sans-I/O + `compio-driver` network engine** (`engine/`) with **Zig modules and C-ABI bindings** (`src/`):

### Rust Network Engine (`engine/`, crate `z-net-engine`)
- **Async I/O**: Single-threaded proactor built on `compio-driver` (`io-uring` + `polling` on Linux, `polling` on other platforms) and `compio-buf`.
- **TLS 1.3**: Powered by **BoringSSL** (`boring` crate + `webpki-roots`), with session resumption and configurable TLS fingerprint profiles.
- **HTTP/1.1, HTTP/2 & HTTP/3/QUIC**:
  - HTTP/1.1 (`httparse`, `http`) with connection pooling, cookie jar, caching, and Alt-Svc.
  - HTTP/2 (`h2-sans-io`, `fluke-hpack`).
  - QUIC & HTTP/3 (`quiche` with `boringssl-boring-crate`).
- **Protocols & Transport**: WebSocket (including H3 WebSocket), WebTransport, HTTP 103 Early Hints, Fetch client, and DNS (UDP, DoH, DoT, DoH3, hosts, cache).
- **Compression, Proxies & Auth**: Zstd, Brotli, and deflate/gzip (`zstd`, `brotli`, `flate2`); HTTP and SOCKS proxies (`socks`); optional NTLM/Kerberos authentication via the `enterprise-auth` Cargo feature (`libgssapi` / `sspi`).
- **Security & Observability**: OCSP handling, privacy DNS (DoH3/DoT), and monitoring hooks.
- **C ABI**: Builds as `libz_net_engine.a` (`staticlib` + `rlib`) for Zig FFI integration.

### Zig Layer (`src/`, built via `build.zig`)
- **Core & FFI**: `root.zig` (exports the `znet` static library), `comptime_safety.zig`, `z_body_ring.zig`, `z_network_bridge.zig`, and `z_socket`.
- **Protocol & Transport Wrappers**: `z_tls` (FFI bridge to `engine/`), `z_quic`, `z_http3`, `z_webtransport`, `z_websocket`, `z_compression`, and `z_proxy` (including PAC support).
- **Policy, Config & Operations**: `z_policy` (SOP/CORS/CSP tests and rules), `z_config`, `z_health`, and `z_monitoring`.
- **Additional Modules in `src/`**: `z_http`, `z_dns`, `z_fetch`, `z_cache`, `z_early_hints`, `z_prioritization`, `z_performance`, `z_security`, and `z_pipeline`.

## Prerequisites

- **Zig**: `0.16.0`
- **Rust**: Toolchain supporting `rust-version = "1.99"` (see `engine/Cargo.toml`)
- **Native build tools**: C/C++ toolchain and CMake/Perl required to compile BoringSSL and `quiche`
- **Optional (`enterprise-auth` feature)**: `libkrb5-dev` on Linux (macOS ships GSSAPI; Windows uses SSPI)

## Build & Test

### Build

```bash
# Build the Rust network engine static library (engine/target/release/libz_net_engine.a)
cd engine && cargo build --release --lib && cd ..

# Build the Zig static library (libznet)
zig build

# Build Zig with Rust engine FFI linked
zig build -Dznet-link-rust=true
```

### Run Tests

```bash
# Run all Zig module tests
zig build test --summary all

# Run all Rust engine tests
cd engine && cargo test
```

See [TESTING.md](TESTING.md) for full details on test targets and optional features.

## Documentation

| Document | Description |
|----------|-------------|
| [TESTING.md](TESTING.md) | Zig and Rust test commands and suite layout |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture overview |
| [API_REFERENCE.md](API_REFERENCE.md) | API reference |
| [QUICKSTART.md](QUICKSTART.md) | Quick start guide |
| [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) | Contributor guide |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Deployment guide |

## License

MIT License
