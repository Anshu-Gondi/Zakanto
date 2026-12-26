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

/// Types definition is done here
pub const Status = enum(c_int) {
    ok = 0,
    invalid_arg = 1,
    buffer_too_small = 2,
    io_error = 3,
    mismatch = 4,

    // v0.3.0 superset additions
    invalid_license = 5,
    invalid_signature = 6,
    expired_license = 7,
    clock_rollback = 8,
    not_initialized = 9,
    auth_failed = 10,
    invalid_envelope = 11,
};

pub const CpuFeatures = struct {
    pub const sse42: u64 = 1 << 0;
    pub const avx2: u64 = 1 << 1;
    pub const avx512: u64 = 1 << 2;
    pub const neon: u64 = 1 << 3;
    pub const dotprod: u64 = 1 << 4;
    pub const aes_ni: u64 = 1 << 5;
    pub const amx: u64 = 1 << 6;
    pub const neon_fp16: u64 = 1 << 7;
    pub const sha512: u64 = 1 << 8;
};

pub const ThreadCounts = extern struct {
    logical_threads: u64,
    dual_thread_cores: u64,
    single_thread_cores: u64,

    pub fn init(dual_thread_cores: u64, single_thread_cores: u64) ThreadCounts {
        return .{
            .logical_threads = (dual_thread_cores * 2) + single_thread_cores,
            .dual_thread_cores = dual_thread_cores,
            .single_thread_cores = single_thread_cores,
        };
    }

    pub fn physicalCores(self: ThreadCounts) u64 {
        return self.dual_thread_cores + self.single_thread_cores;
    }

    pub fn computedLogicalThreads(self: ThreadCounts) u64 {
        return (self.dual_thread_cores * 2) + self.single_thread_cores;
    }

    pub fn pack64(self: ThreadCounts) u64 {
        const dual_hi: u64 = @truncate(self.dual_thread_cores);
        const single_lo: u64 = @truncate(self.single_thread_cores);
        return (dual_hi << 32) | single_lo;
    }
};

comptime {
    if (@offsetOf(ThreadCounts, "logical_threads") != 0) @compileError("ThreadCounts.logical_threads offset");
    if (@offsetOf(ThreadCounts, "dual_thread_cores") != 8) @compileError("ThreadCounts.dual_thread_cores offset");
    if (@offsetOf(ThreadCounts, "single_thread_cores") != 16) @compileError("ThreadCounts.single_thread_cores offset");
}

pub const Signals = extern struct {
    simd_lanes: u64,
    cpu_count: u64,
    cpu_features: u64,
    machine_id_hash64: u64,
    first_run_unix_secs: u64,
    current_unix_secs: u64,
    battery_percent: c_int,
    battery_charging: u32,
    hw_entropy_seed: u64,
};
comptime {
    if (@offsetOf(Signals, "simd_lanes") != 0) @compileError("Signals.simd_lanes offset");
    if (@offsetOf(Signals, "cpu_count") != 8) @compileError("Signals.cpu_count offset");
    if (@offsetOf(Signals, "cpu_features") != 16) @compileError("Signals.cpu_features offset");
    if (@offsetOf(Signals, "machine_id_hash64") != 24) @compileError("Signals.machine_id_hash64 offset");
    if (@offsetOf(Signals, "first_run_unix_secs") != 32) @compileError("Signals.first_run_unix_secs offset");
    if (@offsetOf(Signals, "current_unix_secs") != 40) @compileError("Signals.current_unix_secs offset");
    if (@offsetOf(Signals, "battery_percent") != 48) @compileError("Signals.battery_percent offset");
    if (@offsetOf(Signals, "battery_charging") != 52) @compileError("Signals.battery_charging offset");
    if (@offsetOf(Signals, "hw_entropy_seed") != 56) @compileError("Signals.hw_entropy_seed offset");
    if (@sizeOf(Signals) != 64) @compileError("Signals must be 64 bytes");
}

comptime {
    if (@alignOf(Signals) < 8) {
        @compileError("Signals alignment unexpectedly small");
    }
    if (@sizeOf(Signals) % 8 != 0) {
        @compileError("Signals size is not 8-byte aligned");
    }
    if (@alignOf(ThreadCounts) < 8) {
        @compileError("ThreadCounts alignment unexpectedly small");
    }
    if (@sizeOf(ThreadCounts) != 24) {
        @compileError("ThreadCounts must be exactly 24 bytes");
    }
}

pub fn statusCode(s: Status) c_int {
    return @backingInt(s);
}

// --- v0.3.0 sealed-key POD for binary sealing ---
pub const SealedKey = extern struct {
    bytes: [32]u8 align(64),
    seal_tag: u64,
    _pad: [24]u8,
};

comptime {
    if (@sizeOf(SealedKey) != 64) @compileError("SealedKey must be 64 bytes");
    if (@alignOf(SealedKey) != 64) @compileError("SealedKey align 64");
    if (@offsetOf(SealedKey, "bytes") != 0) @compileError("SealedKey.bytes offset");
    if (@offsetOf(SealedKey, "seal_tag") != 32) @compileError("SealedKey.seal_tag offset");
    if (@offsetOf(SealedKey, "_pad") != 40) @compileError("SealedKey._pad offset");
}

// --- v0.3.0 high-level license result (C ABI) ---
pub const LicenseResult = extern struct {
    license_id: [16]u8,
    tier: u8,
    max_devices: u8,
    issued_unix: u64,
    expires_unix: u64,
    key: [32]u8,
};

comptime {
    if (@sizeOf(LicenseResult) != 72) @compileError("LicenseResult must be 72 bytes");
    if (@offsetOf(LicenseResult, "issued_unix") != 24) @compileError("LicenseResult.issued_unix offset");
    if (@offsetOf(LicenseResult, "expires_unix") != 32) @compileError("LicenseResult.expires_unix offset");
    if (@offsetOf(LicenseResult, "key") != 40) @compileError("LicenseResult.key offset");
    if (@offsetOf(LicenseResult, "tier") != 16) @compileError("LicenseResult.tier offset");
    if (@offsetOf(LicenseResult, "max_devices") != 17) @compileError("LicenseResult.max_devices offset");
}

comptime {
    if (@typeInfo(Status).@"enum".tag_type != c_int) {
        @compileError("Status must be enum(c_int) to match C ABI");
    }
}

test "types: Status enum values and statusCode helper" {
    const std = @import("std");

    try std.testing.expectEqual(@as(c_int, 0), @backingInt(Status.ok));
    try std.testing.expectEqual(@as(c_int, 1), @backingInt(Status.invalid_arg));
    try std.testing.expectEqual(@as(c_int, 2), @backingInt(Status.buffer_too_small));
    try std.testing.expectEqual(@as(c_int, 3), @backingInt(Status.io_error));
    try std.testing.expectEqual(@as(c_int, 4), @backingInt(Status.mismatch));
    try std.testing.expectEqual(@as(c_int, 5), @backingInt(Status.invalid_license));
    try std.testing.expectEqual(@as(c_int, 6), @backingInt(Status.invalid_signature));
    try std.testing.expectEqual(@as(c_int, 7), @backingInt(Status.expired_license));
    try std.testing.expectEqual(@as(c_int, 8), @backingInt(Status.clock_rollback));
    try std.testing.expectEqual(@as(c_int, 9), @backingInt(Status.not_initialized));
    try std.testing.expectEqual(@as(c_int, 10), @backingInt(Status.auth_failed));
    try std.testing.expectEqual(@as(c_int, 11), @backingInt(Status.invalid_envelope));

    try std.testing.expectEqual(@as(c_int, 0), statusCode(.ok));
    try std.testing.expectEqual(@as(c_int, 1), statusCode(.invalid_arg));
    try std.testing.expectEqual(@as(c_int, 2), statusCode(.buffer_too_small));
    try std.testing.expectEqual(@as(c_int, 3), statusCode(.io_error));
    try std.testing.expectEqual(@as(c_int, 4), statusCode(.mismatch));
    try std.testing.expectEqual(@as(c_int, 5), statusCode(.invalid_license));
    try std.testing.expectEqual(@as(c_int, 6), statusCode(.invalid_signature));
    try std.testing.expectEqual(@as(c_int, 7), statusCode(.expired_license));
    try std.testing.expectEqual(@as(c_int, 8), statusCode(.clock_rollback));
    try std.testing.expectEqual(@as(c_int, 9), statusCode(.not_initialized));
    try std.testing.expectEqual(@as(c_int, 10), statusCode(.auth_failed));
    try std.testing.expectEqual(@as(c_int, 11), statusCode(.invalid_envelope));
}

test "types: CpuFeatures bitflags are distinct powers of two" {
    const std = @import("std");

    try std.testing.expectEqual(@as(u64, 1), CpuFeatures.sse42);
    try std.testing.expectEqual(@as(u64, 2), CpuFeatures.avx2);
    try std.testing.expectEqual(@as(u64, 4), CpuFeatures.avx512);
    try std.testing.expectEqual(@as(u64, 8), CpuFeatures.neon);
    try std.testing.expectEqual(@as(u64, 16), CpuFeatures.dotprod);
    try std.testing.expectEqual(@as(u64, 32), CpuFeatures.aes_ni);
    try std.testing.expectEqual(@as(u64, 64), CpuFeatures.amx);
    try std.testing.expectEqual(@as(u64, 128), CpuFeatures.neon_fp16);
    try std.testing.expectEqual(@as(u64, 256), CpuFeatures.sha512);

    const all = CpuFeatures.sse42 |
        CpuFeatures.avx2 |
        CpuFeatures.avx512 |
        CpuFeatures.neon |
        CpuFeatures.dotprod |
        CpuFeatures.aes_ni |
        CpuFeatures.amx |
        CpuFeatures.neon_fp16 |
        CpuFeatures.sha512;
    try std.testing.expectEqual(@as(u64, 9), @popCount(all));

    const combined = CpuFeatures.avx2 | CpuFeatures.amx | CpuFeatures.neon_fp16 | CpuFeatures.sha512;
    try std.testing.expect((combined & CpuFeatures.avx2) != 0);
    try std.testing.expect((combined & CpuFeatures.amx) != 0);
    try std.testing.expect((combined & CpuFeatures.neon_fp16) != 0);
    try std.testing.expect((combined & CpuFeatures.sha512) != 0);
    try std.testing.expect((combined & CpuFeatures.neon) == 0);
}

test "types: ThreadCounts core accounting and pack64" {
    const std = @import("std");

    const zero_tc = std.mem.zeroes(ThreadCounts);
    try std.testing.expectEqual(@as(u64, 0), zero_tc.logical_threads);
    try std.testing.expectEqual(@as(u64, 0), zero_tc.dual_thread_cores);
    try std.testing.expectEqual(@as(u64, 0), zero_tc.single_thread_cores);
    try std.testing.expectEqual(@as(u64, 0), zero_tc.physicalCores());
    try std.testing.expectEqual(@as(u64, 0), zero_tc.computedLogicalThreads());
    try std.testing.expectEqual(@as(u64, 0), zero_tc.pack64());

    // Example hybrid layout: 6 dual-thread cores (12 threads) + 4 single-thread cores (4 threads) = 16 logical threads
    const tc = ThreadCounts.init(6, 4);
    try std.testing.expectEqual(@as(u64, 16), tc.logical_threads);
    try std.testing.expectEqual(@as(u64, 10), tc.physicalCores());
    try std.testing.expectEqual(@as(u64, 16), tc.computedLogicalThreads());
    try std.testing.expectEqual(@as(u64, (@as(u64, 6) << 32) | 4), tc.pack64());

    // Distinct counts produce distinct packed 64-bit values
    const swapped = ThreadCounts.init(4, 6);
    try std.testing.expect(tc.pack64() != swapped.pack64());
}

test "types: Signals layout and zero-initialization" {
    const std = @import("std");

    const sig = std.mem.zeroes(Signals);
    try std.testing.expectEqual(@as(u64, 0), sig.simd_lanes);
    try std.testing.expectEqual(@as(u64, 0), sig.cpu_count);
    try std.testing.expectEqual(@as(u64, 0), sig.cpu_features);
    try std.testing.expectEqual(@as(u64, 0), sig.machine_id_hash64);
    try std.testing.expectEqual(@as(u64, 0), sig.first_run_unix_secs);
    try std.testing.expectEqual(@as(u64, 0), sig.current_unix_secs);
    try std.testing.expectEqual(@as(c_int, 0), sig.battery_percent);
    try std.testing.expectEqual(@as(u32, 0), sig.battery_charging);
    try std.testing.expectEqual(@as(u64, 0), sig.hw_entropy_seed);

    try std.testing.expect(@alignOf(Signals) >= 8);
    try std.testing.expectEqual(@as(usize, 0), @sizeOf(Signals) % 8);
}

test "types: Status switch is exhaustive" {
    const std = @import("std");

    const s: Status = .ok;
    const n: c_int = switch (s) {
        .ok => 0,
        .invalid_arg => 1,
        .buffer_too_small => 2,
        .io_error => 3,
        .mismatch => 4,
        .invalid_license => 5,
        .invalid_signature => 6,
        .expired_license => 7,
        .clock_rollback => 8,
        .not_initialized => 9,
        .auth_failed => 10,
        .invalid_envelope => 11,
    };
    try std.testing.expectEqual(@as(c_int, 0), n);
}

test "types: SealedKey is 64-byte aligned in practice" {
    const std = @import("std");

    var key: SealedKey align(64) = undefined;
    const addr = @intFromPtr(&key);
    try std.testing.expectEqual(@as(usize, 0), addr % 64);
}
