// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//! Zakanto — local-first licensing, cryptographic token verification,
//! and hardware-binding SDK.
//!
//! Copyright (C) 2026 Anshu Gondi
//!
//! This file is part of Zakanto v0.3.0 and later editions (the
//! `zakanto-native/` directory). It is dual-licensed under the GNU
//! General Public License v3 (GPLv3) OR the Zakanto Commercial
//! License — see LICENSE and COMMERCIAL-LICENSE.md at the repository
//! root.
//!
//! This program is free software: you can redistribute it and/or modify
//! it under the terms of the GNU General Public License as published by
//! the Free Software Foundation, either version 3 of the License, or
//! (at your option) any later version.
//!
//! This program is distributed in the hope that it will be useful,
//! but WITHOUT ANY WARRANTY; without even the implied warranty of
//! MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//! GNU General Public License for more details.
//!
//! You should have received a copy of the GNU General Public License
//! along with this program.  If not, see <https://www.gnu.org/licenses/>.

const std = @import("std");
const types = @import("types.zig");
const crypto_mod = @import("crypto.zig");
const build_seal = @import("build_seal");

// ---- Build-seal module contract — pinned at comptime ----
// build.zig generates ZAKANTO_BUILD_SEAL_BYTES as [8]u8; deriveCodedKey
// appends those 8 bytes to the domain salt. If the type changes, the
// @memcpy below fails to compile, but the explicit assert makes the
// contract readable.
comptime {
    if (@sizeOf(@TypeOf(build_seal.ZAKANTO_BUILD_SEAL_BYTES)) != 8) {
        @compileError("ZAKANTO_BUILD_SEAL_BYTES must be exactly 8 bytes");
    }
}

pub const AlignedKey32 = extern struct {
    bytes: [32]u8 align(64),
};

// ---- AlignedKey32 ABI layout — pinned at comptime ----
// The in-memory type is 64 bytes (32 data + 32 align(64) padding). The
// file written by enrollment.zig is the 32-byte `bytes` field only.
comptime {
    if (@sizeOf(@FieldType(AlignedKey32, "bytes")) != 32) {
        @compileError("AlignedKey32.bytes must be 32 bytes");
    }
    if (@sizeOf(AlignedKey32) != 64) {
        @compileError("AlignedKey32 must be 64 bytes in memory (32 data + 32 align pad)");
    }
    if (@alignOf(AlignedKey32) != 64) {
        @compileError("AlignedKey32 must be 64-byte aligned");
    }
    if (@offsetOf(AlignedKey32, "bytes") != 0) {
        @compileError("AlignedKey32.bytes must be at offset 0");
    }
}

/// Writes the 32-byte derived key into `out_key` and returns status.
/// `out_key` must be exactly 32 bytes.
pub fn deriveCodedKey(
    signals: *const types.Signals,
    domain_salt: []const u8,
    machine_id: []const u8,
    out_key: *[32]u8,
) types.Status {
    if (domain_salt.len == 0) return .invalid_arg;

    // Single-source-of-truth locals: the buffer size and the build-seal
    // byte count. The @memcpy slice and the limit check both use these,
    // so a future size change cannot drift.
    const sealed_salt_buf_len = 1024;
    const seal_bytes_len = @sizeOf(@TypeOf(build_seal.ZAKANTO_BUILD_SEAL_BYTES));

    if (domain_salt.len + seal_bytes_len > sealed_salt_buf_len) return .invalid_arg;
    var sealed_salt_buf: [sealed_salt_buf_len]u8 = undefined;
    @memcpy(sealed_salt_buf[0..domain_salt.len], domain_salt);
    @memcpy(sealed_salt_buf[domain_salt.len..][0..seal_bytes_len], &build_seal.ZAKANTO_BUILD_SEAL_BYTES);
    const sealed_salt = sealed_salt_buf[0 .. domain_salt.len + seal_bytes_len];

    return crypto_mod.deriveKey32(signals, sealed_salt, machine_id, out_key);
}

pub fn verifyKey(expected: *const [32]u8, actual: *const [32]u8) types.Status {
    return crypto_mod.verifyConstantTime32(expected, actual);
}

pub fn unmaskWord(key: *const [32]u8, slot_index: u64, masked_word: u64) u64 {
    return crypto_mod.unmaskWord(key, slot_index, masked_word);
}

// ============================================================
// Tests
// ============================================================

test "seal: deriveCodedKey produces distinct keys for distinct salts" {
    const signals = std.mem.zeroes(types.Signals);
    var key_a: [32]u8 = undefined;
    var key_b: [32]u8 = undefined;

    try std.testing.expectEqual(
        types.Status.ok,
        deriveCodedKey(&signals, "kinetib.prod", "machine-1", &key_a),
    );
    try std.testing.expectEqual(
        types.Status.ok,
        deriveCodedKey(&signals, "kinetib.stage", "machine-1", &key_b),
    );
    try std.testing.expect(!std.mem.eql(u8, &key_a, &key_b));
}

test "seal: deriveCodedKey rejects empty and oversized salt" {
    const signals = std.mem.zeroes(types.Signals);
    var key: [32]u8 = undefined;

    // Empty salt → invalid_arg
    try std.testing.expectEqual(
        types.Status.invalid_arg,
        deriveCodedKey(&signals, "", "machine-1", &key),
    );

    // domain_salt.len + 8 > 1024 → invalid_arg (1017 + 8 = 1025 > 1024)
    var big_salt: [1017]u8 = undefined;
    @memset(&big_salt, 'x');
    try std.testing.expectEqual(
        types.Status.invalid_arg,
        deriveCodedKey(&signals, &big_salt, "machine-1", &key),
    );

    // Exactly at the boundary: 1016 + 8 = 1024 → ok
    var boundary_salt: [1016]u8 = undefined;
    @memset(&boundary_salt, 'y');
    try std.testing.expectEqual(
        types.Status.ok,
        deriveCodedKey(&signals, &boundary_salt, "machine-1", &key),
    );
}
