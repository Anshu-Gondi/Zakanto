// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//
// Zakanto — local-first licensing, cryptographic token verification,
// and hardware-binding SDK.
//
// Copyright (C) 2026 Anshu Gondi
//
// This file is part of Zakanto v0.3.0 and later editions (covering
// the native Zig/C-ABI core, language consumers/wrappers, and
// compatibility shims). It is dual-licensed under the GNU General
// Public License v3 (GPLv3) OR the Zakanto Commercial License — see
// LICENSE and COMMERCIAL-LICENSE.md at the repository root.

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const enable_encrypter = b.option(
        bool,
        "enable-encrypter",
        "Build KZSP/KZSR AEAD envelope layer (Argon2id, X25519, XChaCha20-Poly1305)",
    ) orelse false;

    const profile = b.option(
        []const u8,
        "profile",
        "Build profile for build-seal derivation (debug|release). Default: release",
    ) orelse "release";

    const build_secret = b.option(
        []const u8,
        "build-secret",
        "Optional build secret for build-seal derivation (falls back to ZAKANTO_BUILD_SECRET env)",
    ) orelse (b.graph.environ_map.get("ZAKANTO_BUILD_SECRET") orelse "");

    // Cargo TARGET string for build-seal derivation. Must match build.rs's
    // env::var("TARGET") for the seal to equal Rust's.
    const cargo_target = b.option(
        []const u8,
        "cargo-target",
        "Cargo TARGET string for build-seal derivation (default: Zig triple)",
    ) orelse (target.result.zigTriple(b.allocator) catch "x86_64-linux-gnu");

    const seed = computeBuildSeal(profile, cargo_target, build_secret);

    const seal_file = b.addWriteFiles();
    const seal_src = seal_file.add(
        "build_seal.zig",
        b.fmt(
            \\const std = @import("std");
            \\pub const ZAKANTO_BUILD_SEAL_U64: u64 = 0x{x:0>16};
            \\pub const ZAKANTO_BUILD_SEAL_BYTES: [8]u8 = @bitCast(ZAKANTO_BUILD_SEAL_U64);
            \\
        ,
            .{seed},
        ),
    );

    const opts = b.addOptions();
    opts.addOption(bool, "enable_encrypter", enable_encrypter);

    const root_mod = b.createModule(.{ .root_source_file = b.path("src/lib.zig"), .target = target, .optimize = optimize, .pic = true, .link_libc = true });
    root_mod.addImport("build_seal", b.createModule(.{
        .root_source_file = seal_src,
        .target = target,
        .optimize = optimize,
    }));
    root_mod.addImport("build_options", opts.createModule());

    const lib = b.addLibrary(.{
        .name = "zakanto",
        .root_module = root_mod,
        .linkage = .static,
    });
    lib.bundle_compiler_rt = true;
    b.installArtifact(lib);

    const shared = b.addLibrary(.{
        .name = "zakanto",
        .root_module = root_mod,
        .linkage = .dynamic,
    });
    b.installArtifact(shared);

    const install_header = b.addInstallHeaderFile(b.path("include/zakanto.h"), "zakanto.h");
    b.getInstallStep().dependOn(&install_header.step);

    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cli_mod.addImport("zakanto", root_mod);
    cli_mod.addImport("build_seal", b.createModule(.{
        .root_source_file = seal_src,
        .target = target,
        .optimize = optimize,
    }));
    cli_mod.addImport("build_options", opts.createModule());

    const cli = b.addExecutable(.{
        .name = "zakanto-native",
        .root_module = cli_mod,
    });
    b.installArtifact(cli);

    const unit_tests = b.addTest(.{ .root_module = root_mod });
    const run_tests = b.addRunArtifact(unit_tests);
    b.step("test", "Run unit tests").dependOn(&run_tests.step);
}

fn computeBuildSeal(profile: []const u8, target: []const u8, secret: []const u8) u64 {
    var seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for (profile) |b| {
        seed = std.math.rotl(u64, seed, 7) ^ @as(u64, b);
        seed = seed *% 0xbf58_476d_1ce4_e5b9;
    }
    for (target) |b| {
        seed = std.math.rotl(u64, seed, 11) ^ @as(u64, b);
        seed = seed *% 0x94d0_49bb_1331_11eb;
    }
    for (secret) |b| {
        seed = std.math.rotl(u64, seed, 13) ^ @as(u64, b);
        seed = seed *% 0xd6e8_feb8_6659_fd93;
    }
    return seed;
}
