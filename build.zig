const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const target = b.standardTargetOptions(.{});

    // ============================================================
    // Phase 4.1: Automate Cargo Build Step
    // ============================================================
    const target_triple: ?[]const u8 = if (target.result.abi.isAndroid()) switch (target.result.cpu.arch) {
        .aarch64 => "aarch64-linux-android",
        .arm => "armv7-linux-androideabi",
        .x86_64 => "x86_64-linux-android",
        .x86 => "i686-linux-android",
        else => null,
    } else null;

    const cargo_build = if (target_triple) |triple|
        b.addSystemCommand(&.{
            "cargo",           "build",             "--release", "--lib",
            "--manifest-path", "engine/Cargo.toml", "--target",  triple,
        })
    else
        b.addSystemCommand(&.{
            "cargo",           "build",             "--release", "--lib",
            "--manifest-path", "engine/Cargo.toml",
        });

    const rust_lib_name = if (target.result.os.tag == .windows and target.result.abi == .msvc)
        "z_net_engine.lib"
    else
        "libz_net_engine.a";
    const rust_lib_path = if (target_triple) |triple|
        b.path(b.fmt("engine/target/{s}/release/{s}", .{ triple, rust_lib_name }))
    else
        b.path(b.fmt("engine/target/release/{s}", .{rust_lib_name}));

    // Module Definitions
    const comptime_safety = b.addModule("comptime_safety", .{
        .root_source_file = b.path("src/comptime_safety.zig"),
        .target = target,
        .optimize = optimize,
    });

    const z_socket = b.addModule("z_socket", .{
        .root_source_file = b.path("src/z_socket/socket.zig"),
        .target = target,
        .optimize = optimize,
    });

    const z_body_ring = b.addModule("z_body_ring", .{
        .root_source_file = b.path("src/z_body_ring.zig"),
        .target = target,
        .optimize = optimize,
    });
    z_body_ring.addImport("comptime_safety", comptime_safety);

    const z_network_bridge = b.addModule("z_network_bridge", .{
        .root_source_file = b.path("src/z_network_bridge.zig"),
        .target = target,
        .optimize = optimize,
    });
    z_network_bridge.addImport("comptime_safety", comptime_safety);
    z_network_bridge.addImport("z_body_ring", z_body_ring);

    const z_config = b.addModule("z_config", .{
        .root_source_file = b.path("src/z_config/validator.zig"),
        .target = target,
        .optimize = optimize,
    });

    const z_health = b.addModule("z_health", .{
        .root_source_file = b.path("src/z_health/checker.zig"),
        .target = target,
        .optimize = optimize,
    });

    const z_monitoring = b.addModule("z_monitoring", .{
        .root_source_file = b.path("src/z_monitoring/dashboard.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Feature 1: Compression
    const z_compression = b.addModule("z_compression", .{
        .root_source_file = b.path("src/z_compression/compression.zig"),
        .target = target,
        .optimize = optimize,
    });
    z_compression.addImport("z_body_ring", z_body_ring);

    // Feature 2: Proxies
    const z_proxy = b.addModule("z_proxy", .{
        .root_source_file = b.path("src/z_proxy/proxy.zig"),
        .target = target,
        .optimize = optimize,
    });
    z_proxy.addImport("z_socket", z_socket);

    // Feature 3: WebTransport
    const z_webtransport = b.addModule("z_webtransport", .{
        .root_source_file = b.path("src/z_webtransport/webtransport.zig"),
        .target = target,
        .optimize = optimize,
    });
    const z_quic = b.addModule("z_quic", .{
        .root_source_file = b.path("src/z_quic/quic.zig"),
        .target = target,
        .optimize = optimize,
    });
    // z_tls is backed by the rustls C ABI in lean-net (see
    // `engine/src/lib.rs`). The static library itself is gated on a
    // build option so the default test build does not need the full
    // transitive Rust dependency graph; passing `-Dznet-link-rust=true`
    // enables the FFI link for downstream executables that need a
    // real TLS implementation.
    const link_rust = b.option(bool, "znet-link-rust", "Link the z-net-engine static lib (libz_net_engine.a) into Zig modules that consume its C ABI") orelse false;
    const z_tls = b.createModule(.{
        .root_source_file = b.path("src/z_tls/tls.zig"),
        .target = target,
        .optimize = optimize,
    });
    if (link_rust) {
        z_tls.addObjectFile(rust_lib_path);
        z_tls.link_libc = true;
    }
    z_tls.addImport("z_socket", z_socket);
    z_tls.addImport("z_proxy", z_proxy);
    z_quic.addImport("z_socket", z_socket);
    z_quic.addImport("z_tls", z_tls);
    const z_http3 = b.addModule("z_http3", .{
        .root_source_file = b.path("src/z_http3/http3.zig"),
        .target = target,
        .optimize = optimize,
    });
    z_webtransport.addImport("z_quic", z_quic);
    z_webtransport.addImport("z_http3", z_http3);

    // Root module
    const znet = b.addModule("znet", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    znet.addImport("comptime_safety", comptime_safety);
    znet.addImport("z_body_ring", z_body_ring);
    znet.addImport("z_network_bridge", z_network_bridge);
    znet.addImport("z_socket", z_socket);

    // C-ABI Static Library for Go / CGO interop
    const libznet = b.addLibrary(.{
        .name = "znet",
        .linkage = .static,
        .root_module = znet,
    });
    b.installArtifact(libznet);

    // Tests
    const test_step = b.step("test", "Run all tests");

    const modules_to_test = [_]*std.Build.Module{
        comptime_safety, z_body_ring, z_socket, z_network_bridge, z_config, z_health, z_monitoring,
        z_compression,   z_proxy,     z_tls,    z_webtransport,   z_quic,
    };

    for (modules_to_test) |mod| {
        const t = b.addTest(.{
            .root_module = mod,
        });
        const run_t = b.addRunArtifact(t);
        test_step.dependOn(&run_t.step);
    }

    // PAC lives beside proxy.zig but is not imported by the z_proxy module,
    // so give it its own test artifact.
    const pac_test = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/z_proxy/pac.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(pac_test).step);

    const policy_test = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/z_policy/policy_tests.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(policy_test).step);

    const ws_test = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/z_websocket/websocket_protocol.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(ws_test).step);

    _ = cargo_build;
}
