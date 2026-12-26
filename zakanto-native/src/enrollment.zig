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
const signals_mod = @import("signals.zig");
const seal_mod = @import("seal.zig");

/// The enrolled_key_file (coded_key.bin) is a raw 32-byte AlignedKey32.bytes.
/// The Rust side reads the same 32-byte file — must match byte-for-byte.
pub const KEY_FILE_LEN: usize = 32;

comptime {
    if (KEY_FILE_LEN != 32) @compileError("KEY_FILE_LEN must remain 32 — wire-incompatible");
    if (@sizeOf(@FieldType(seal_mod.AlignedKey32, "bytes")) != KEY_FILE_LEN) {
        @compileError("AlignedKey32.bytes field size must equal KEY_FILE_LEN");
    }
    // The struct itself is 64 bytes (32 data + 32 padding to align(64)),
    // but the file stores only the 32-byte `bytes` field.
    if (@sizeOf(seal_mod.AlignedKey32) != 64) {
        @compileError("AlignedKey32 must be 64 bytes in memory (32 data + 32 align pad)");
    }
}

pub fn enrollOrVerifyStartup(
    alloc: std.mem.Allocator,
    state_file: []const u8,
    enrolled_key_file: []const u8,
    domain_salt: []const u8,
) !seal_mod.AlignedKey32 {
    const signals = try signals_mod.collectSignalsFile(alloc, state_file);
    const machine_id = try signals_mod.collectNormalizedMachineId(alloc);
    defer alloc.free(machine_id);

    var current_key_bytes: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &current_key_bytes);
    const s = seal_mod.deriveCodedKey(&signals, domain_salt, machine_id, &current_key_bytes);
    if (s != .ok) return statusToError(s);

    const current_key = seal_mod.AlignedKey32{ .bytes = current_key_bytes };

    const io = signals_mod.getIo() orelse return error.IoUnavailable;

    // File exists → read and verify constant-time.
    // Limit is 2× the file size so a corrupted/oversized file is read and
    // caught by the length check below (KeyMismatch), not by StreamTooLong.
    const existing: ?[]u8 = std.Io.Dir.cwd().readFileAlloc(io, enrolled_key_file, alloc, .limited(64)) catch |e| switch (e) {
        error.FileNotFound => null,
        else => return e,
    };

    if (existing) |bytes| {
        defer alloc.free(bytes);
        if (bytes.len != KEY_FILE_LEN) return error.KeyMismatch;
        var expected: [32]u8 = undefined;
        @memcpy(&expected, bytes[0..KEY_FILE_LEN]);
        const v = seal_mod.verifyKey(&expected, &current_key.bytes);
        if (v != .ok) return error.KeyMismatch;
        return current_key;
    } else {
        // Enroll: write the derived key to disk
        if (std.fs.path.dirname(enrolled_key_file)) |parent| {
            if (parent.len > 0) {
                std.Io.Dir.cwd().createDirPath(io, parent) catch {};
            }
        }
        var f = try std.Io.Dir.cwd().createFile(io, enrolled_key_file, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, &current_key.bytes);
        return current_key;
    }
}

fn statusToError(s: types.Status) anyerror {
    return switch (s) {
        .ok => unreachable,
        .invalid_arg => error.InvalidArgument,
        .buffer_too_small => error.BufferTooSmall,
        .io_error => error.IoError,
        .mismatch => error.KeyMismatch,
        .invalid_license => error.InvalidLicense,
        .invalid_signature => error.InvalidSignature,
        .expired_license => error.ExpiredLicense,
        .clock_rollback => error.ClockRollback,
        .not_initialized => error.NotInitialized,
        .auth_failed => error.AuthenticationFailed,
        .invalid_envelope => error.InvalidEnvelope,
    };
}

test "enrollment: enroll then verify returns the same key" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const dir = "/tmp/zakanto_enroll_rt";
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};

    var state_buf: [256]u8 = undefined;
    const state_file = try std.fmt.bufPrint(&state_buf, "{s}/first_run.bin", .{dir});
    var key_buf: [256]u8 = undefined;
    const key_file = try std.fmt.bufPrint(&key_buf, "{s}/coded_key.bin", .{dir});

    const k1 = try enrollOrVerifyStartup(alloc, state_file, key_file, "kinetib.prod");
    const k2 = try enrollOrVerifyStartup(alloc, state_file, key_file, "kinetib.prod");
    try std.testing.expectEqualSlices(u8, &k1.bytes, &k2.bytes);
}

test "enrollment: tampered coded_key.bin returns KeyMismatch" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const dir = "/tmp/zakanto_enroll_tamper";
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};

    var state_buf: [256]u8 = undefined;
    const state_file = try std.fmt.bufPrint(&state_buf, "{s}/first_run.bin", .{dir});
    var key_buf: [256]u8 = undefined;
    const key_file = try std.fmt.bufPrint(&key_buf, "{s}/coded_key.bin", .{dir});

    _ = try enrollOrVerifyStartup(alloc, state_file, key_file, "kinetib.prod");

    var key_bytes = try std.Io.Dir.cwd().readFileAlloc(io, key_file, alloc, .limited(64));
    defer alloc.free(key_bytes);
    key_bytes[0] ^= 0xFF;
    var f = try std.Io.Dir.cwd().createFile(io, key_file, .{});
    defer f.close(io);
    try f.writeStreamingAll(io, key_bytes);

    try std.testing.expectError(
        error.KeyMismatch,
        enrollOrVerifyStartup(alloc, state_file, key_file, "kinetib.prod"),
    );
}

test "enrollment: different domain_salt produces different key" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const dir_a = "/tmp/zakanto_enroll_salt_a";
    const dir_b = "/tmp/zakanto_enroll_salt_b";
    std.Io.Dir.cwd().deleteTree(io, dir_a) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, dir_a) catch {};
    std.Io.Dir.cwd().deleteTree(io, dir_b) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, dir_b) catch {};

    var sa_buf: [256]u8 = undefined;
    const sa = try std.fmt.bufPrint(&sa_buf, "{s}/first_run.bin", .{dir_a});
    var ka_buf: [256]u8 = undefined;
    const ka = try std.fmt.bufPrint(&ka_buf, "{s}/coded_key.bin", .{dir_a});

    var sb_buf: [256]u8 = undefined;
    const sb = try std.fmt.bufPrint(&sb_buf, "{s}/first_run.bin", .{dir_b});
    var kb_buf: [256]u8 = undefined;
    const kb = try std.fmt.bufPrint(&kb_buf, "{s}/coded_key.bin", .{dir_b});

    const key_a = try enrollOrVerifyStartup(alloc, sa, ka, "kinetib.prod");
    const key_b = try enrollOrVerifyStartup(alloc, sb, kb, "kinetib.stage");
    try std.testing.expect(!std.mem.eql(u8, &key_a.bytes, &key_b.bytes));
}
