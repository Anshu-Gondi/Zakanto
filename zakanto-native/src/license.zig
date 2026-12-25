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
const enrollment_mod = @import("enrollment.zig");

pub const LICENSE_MAGIC = "KZLC";
pub const LICENSE_VERSION: u8 = 1;
pub const PAYLOAD_LEN: usize = 39;
pub const SIGNATURE_LEN: usize = 64;
pub const TOKEN_LEN: usize = PAYLOAD_LEN + SIGNATURE_LEN;

comptime {
    if (LICENSE_MAGIC.len != 4) @compileError("LICENSE_MAGIC must be 4 bytes");
    if (!std.mem.eql(u8, LICENSE_MAGIC, "KZLC")) @compileError("LICENSE_MAGIC must be 'KZLC'");
    if (LICENSE_VERSION != 1) @compileError("LICENSE_VERSION must remain 1 — wire-incompatible");
    if (PAYLOAD_LEN != 39) @compileError("PAYLOAD_LEN drift");
    if (SIGNATURE_LEN != 64) @compileError("SIGNATURE_LEN drift");
    if (TOKEN_LEN != 103) @compileError("TOKEN_LEN drift");
}

pub const LicensePayload = extern struct {
    version: u8,
    license_id: [16]u8,
    tier: u8,
    max_devices: u8,
    issued_unix: u64,
    expires_unix: u64,
};

comptime {
    // LicensePayload in-memory layout. The wire format is pinned by the
    // KZLC byte-identical cross-check against Rust (103-byte token).
    // This block catches a field add/reorder that would change the struct size.
    if (@sizeOf(LicensePayload) != 40) @compileError("LicensePayload struct size changed — check encodePayload/decodePayload");
    if (@offsetOf(LicensePayload, "license_id") != 1) @compileError("LicensePayload.license_id offset");
    if (@offsetOf(LicensePayload, "tier") != 17) @compileError("LicensePayload.tier offset");
    if (@offsetOf(LicensePayload, "max_devices") != 18) @compileError("LicensePayload.max_devices offset");
    if (@offsetOf(LicensePayload, "issued_unix") != 24) @compileError("LicensePayload.issued_unix offset");
    if (@offsetOf(LicensePayload, "expires_unix") != 32) @compileError("LicensePayload.expires_unix offset");
}

pub const RecoveryAction = enum {
    healthy,
    needs_rebind_with_stored_license,
    requires_new_license_token,
};

// ============================================================
// Encode / decode
// ============================================================

pub fn encodePayload(p: LicensePayload) [PAYLOAD_LEN]u8 {
    var buf: [PAYLOAD_LEN]u8 = @splat(0);
    @memcpy(buf[0..4], LICENSE_MAGIC);
    buf[4] = p.version;
    @memcpy(buf[5..21], &p.license_id);
    buf[21] = p.tier;
    buf[22] = p.max_devices;
    std.mem.writeInt(u64, buf[23..31], p.issued_unix, .little);
    std.mem.writeInt(u64, buf[31..39], p.expires_unix, .little);
    return buf;
}

pub fn decodePayload(bytes: *const [PAYLOAD_LEN]u8) ?LicensePayload {
    if (!std.mem.eql(u8, bytes[0..4], LICENSE_MAGIC)) return null;
    if (bytes[4] != LICENSE_VERSION) return null;
    const max_devices = bytes[22];
    if (max_devices == 0) return null;

    var license_id: [16]u8 = undefined;
    @memcpy(&license_id, bytes[5..21]);

    const issued = std.mem.readInt(u64, bytes[23..31], .little);
    const expires = std.mem.readInt(u64, bytes[31..39], .little);
    if (expires != 0 and expires < issued) return null;

    return .{
        .version = bytes[4],
        .license_id = license_id,
        .tier = bytes[21],
        .max_devices = max_devices,
        .issued_unix = issued,
        .expires_unix = expires,
    };
}

pub fn isExpiredAt(p: LicensePayload, now_unix: u64) bool {
    return p.expires_unix != 0 and now_unix > p.expires_unix;
}

// ============================================================
// Ed25519 verify
// ============================================================

pub fn verifySignedLicenseAt(
    token: []const u8,
    public_key: *const [32]u8,
    now_unix: u64,
) types.Status {
    if (token.len != TOKEN_LEN) return .invalid_license;

    var payload_bytes: [PAYLOAD_LEN]u8 = undefined;
    @memcpy(&payload_bytes, token[0..PAYLOAD_LEN]);

    const payload = decodePayload(&payload_bytes) orelse return .invalid_license;

    var sig_bytes: [SIGNATURE_LEN]u8 = undefined;
    @memcpy(&sig_bytes, token[PAYLOAD_LEN..TOKEN_LEN]);

    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(public_key.*) catch {
        return .invalid_license;
    };
    const sig = std.crypto.sign.Ed25519.Signature.fromBytes(sig_bytes);
    sig.verifyStrict(payload_bytes[0..PAYLOAD_LEN], pk) catch {
        return .invalid_signature;
    };

    if (isExpiredAt(payload, now_unix)) return .expired_license;
    return .ok;
}

pub fn verifySignedLicense(
    token: []const u8,
    public_key: *const [32]u8,
) types.Status {
    return verifySignedLicenseAt(token, public_key, signals_mod.nowUnixSecs());
}

// ============================================================
// Salt construction
// ============================================================

/// Port of Rust `build_license_salt`: base_salt ++ ':' ++ license_id
pub fn buildLicenseSalt(alloc: std.mem.Allocator, base_salt: []const u8, license_id: *const [16]u8) ![]u8 {
    const out = try alloc.alloc(u8, base_salt.len + 1 + 16);
    @memcpy(out[0..base_salt.len], base_salt);
    out[base_salt.len] = ':';
    @memcpy(out[base_salt.len + 1 ..][0..16], license_id);
    return out;
}

// ============================================================
// Binding-file management — converted to std.Io.Dir
// ============================================================

pub fn resetMachineBindingFiles(state_file: []const u8, key_file: []const u8) !void {
    const io = signals_mod.getIo() orelse return error.IoUnavailable;
    for ([_][]const u8{ state_file, key_file }) |p| {
        std.Io.Dir.cwd().deleteFile(io, p) catch |e| switch (e) {
            error.FileNotFound => {},
            else => return e,
        };
    }
}

pub fn deactivateLocalMachine(
    state_file: []const u8,
    key_file: []const u8,
    license_file: []const u8,
) !void {
    const io = signals_mod.getIo() orelse return error.IoUnavailable;
    for ([_][]const u8{ state_file, key_file, license_file }) |p| {
        std.Io.Dir.cwd().deleteFile(io, p) catch |e| switch (e) {
            error.FileNotFound => {},
            else => return e,
        };
    }
}

fn ensureParentDir(io: std.Io, path: []const u8) void {
    if (std.fs.path.dirname(path)) |parent| {
        if (parent.len > 0) {
            std.Io.Dir.cwd().createDirPath(io, parent) catch {};
        }
    }
}

fn writeAtomic(alloc: std.mem.Allocator, io: std.Io, path: []const u8, data: []const u8) !void {
    ensureParentDir(io, path);
    const tmp_path = try std.fmt.allocPrint(alloc, "{s}.tmp", .{path});
    defer alloc.free(tmp_path);
    {
        var f = try std.Io.Dir.cwd().createFile(io, tmp_path, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, data);
    }
    std.Io.Dir.cwd().rename(tmp_path, std.Io.Dir.cwd(), path, io) catch {
        var f = try std.Io.Dir.cwd().createFile(io, path, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, data);
        std.Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
    };
}

// ============================================================
// activate_or_shift_license_at
// ============================================================

pub const ActivationResult = struct {
    payload: LicensePayload,
    key: seal_mod.AlignedKey32,
};

pub fn activateOrShiftLicenseAt(
    alloc: std.mem.Allocator,
    state_file: []const u8,
    key_file: []const u8,
    license_file: []const u8,
    signed_token: []const u8,
    public_key: *const [32]u8,
    base_salt: []const u8,
    now_unix: u64,
) !ActivationResult {
    if (base_salt.len == 0) return error.InvalidArgument;

    const status = verifySignedLicenseAt(signed_token, public_key, now_unix);
    if (status != .ok) return statusToError(status);

    var payload_bytes: [PAYLOAD_LEN]u8 = undefined;
    @memcpy(&payload_bytes, signed_token[0..PAYLOAD_LEN]);
    const payload = decodePayload(&payload_bytes) orelse return error.InvalidLicense;

    const io = signals_mod.getIo() orelse return error.IoUnavailable;
    try writeAtomic(alloc, io, license_file, signed_token);

    try resetMachineBindingFiles(state_file, key_file);
    const salt = try buildLicenseSalt(alloc, base_salt, &payload.license_id);
    defer alloc.free(salt);

    const key = try enrollment_mod.enrollOrVerifyStartup(alloc, state_file, key_file, salt);

    return .{ .payload = payload, .key = key };
}

pub fn activateOrShiftLicense(
    alloc: std.mem.Allocator,
    state_file: []const u8,
    key_file: []const u8,
    license_file: []const u8,
    signed_token: []const u8,
    public_key: *const [32]u8,
    base_salt: []const u8,
) !ActivationResult {
    return activateOrShiftLicenseAt(
        alloc,
        state_file,
        key_file,
        license_file,
        signed_token,
        public_key,
        base_salt,
        signals_mod.nowUnixSecs(),
    );
}

// ============================================================
// verify_licensed_startup_at
// ============================================================

pub const StartupResult = struct {
    payload: LicensePayload,
    key: seal_mod.AlignedKey32,
    action: RecoveryAction,
};

pub fn verifyLicensedStartupAt(
    alloc: std.mem.Allocator,
    state_file: []const u8,
    key_file: []const u8,
    license_file: []const u8,
    public_key: *const [32]u8,
    base_salt: []const u8,
    now_unix: u64,
) !StartupResult {
    if (base_salt.len == 0) return error.InvalidArgument;

    const io = signals_mod.getIo() orelse return error.IoUnavailable;
    const token_bytes = std.Io.Dir.cwd().readFileAlloc(io, license_file, alloc, .limited(4096)) catch |e| switch (e) {
        error.FileNotFound => return error.InvalidLicense,
        else => return e,
    };
    defer alloc.free(token_bytes);

    try signals_mod.checkClockMonotonicityAt(alloc, state_file, now_unix);

    const status = verifySignedLicenseAt(token_bytes, public_key, now_unix);
    if (status != .ok) return statusToError(status);

    var payload_bytes: [PAYLOAD_LEN]u8 = undefined;
    @memcpy(&payload_bytes, token_bytes[0..PAYLOAD_LEN]);
    const payload = decodePayload(&payload_bytes) orelse return error.InvalidLicense;

    const salt = try buildLicenseSalt(alloc, base_salt, &payload.license_id);
    defer alloc.free(salt);

    const key = enrollment_mod.enrollOrVerifyStartup(alloc, state_file, key_file, salt) catch |e| switch (e) {
        error.KeyMismatch => {
            const s2 = verifySignedLicenseAt(token_bytes, public_key, now_unix);
            if (s2 != .ok) return statusToError(s2);
            return error.KeyMismatch;
        },
        else => return e,
    };

    return .{ .payload = payload, .key = key, .action = .healthy };
}

// ============================================================
// recover_binding_from_stored_license_at
// ============================================================

pub fn recoverBindingFromStoredLicenseAt(
    alloc: std.mem.Allocator,
    state_file: []const u8,
    key_file: []const u8,
    license_file: []const u8,
    public_key: *const [32]u8,
    base_salt: []const u8,
    now_unix: u64,
) !ActivationResult {
    const io = signals_mod.getIo() orelse return error.IoUnavailable;
    const token_bytes = std.Io.Dir.cwd().readFileAlloc(io, license_file, alloc, .limited(4096)) catch |e| switch (e) {
        error.FileNotFound => return error.InvalidLicense,
        else => return e,
    };
    defer alloc.free(token_bytes);

    return activateOrShiftLicenseAt(
        alloc,
        state_file,
        key_file,
        license_file,
        token_bytes,
        public_key,
        base_salt,
        now_unix,
    );
}

// ============================================================
// audit_local_binding_integrity
// ============================================================

pub fn auditLocalBindingIntegrity(
    alloc: std.mem.Allocator,
    state_file: []const u8,
    key_file: []const u8,
    expected_key: *const [32]u8,
) !void {
    const io = signals_mod.getIo() orelse return error.IoUnavailable;
    const state_bytes = std.Io.Dir.cwd().readFileAlloc(io, state_file, alloc, .limited(64)) catch return error.IoError;
    defer alloc.free(state_bytes);
    if (state_bytes.len != 8 and state_bytes.len != 16) return error.IoError;

    const key_bytes = std.Io.Dir.cwd().readFileAlloc(io, key_file, alloc, .limited(64)) catch return error.IoError;
    defer alloc.free(key_bytes);
    if (key_bytes.len != 32) return error.KeyMismatch;

    var actual: [32]u8 = undefined;
    @memcpy(&actual, key_bytes[0..32]);
    const v = seal_mod.verifyKey(expected_key, &actual);
    if (v != .ok) return error.KeyMismatch;

    _ = signals_mod.collectSignalsFile(alloc, state_file) catch {};
    _ = signals_mod.collectMachineIdHash64(alloc) catch {};
}

// ============================================================
// Status → error mapping
// ============================================================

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

// ============================================================
// Tests
// ============================================================

test "license: payload encode/decode roundtrip" {
    const p = LicensePayload{
        .version = LICENSE_VERSION,
        .license_id = "kinetib-lic-0001".*,
        .tier = 1,
        .max_devices = 2,
        .issued_unix = 1_700_000_000,
        .expires_unix = 0,
    };
    const encoded = encodePayload(p);
    const d = decodePayload(&encoded) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 1), d.tier);
    try std.testing.expectEqual(@as(u8, 2), d.max_devices);
    try std.testing.expectEqual(@as(u64, 1_700_000_000), d.issued_unix);
    try std.testing.expectEqual(@as(u64, 0), d.expires_unix);
}

test "license: buildLicenseSalt format" {
    const alloc = std.testing.allocator;
    const lid = "kinetib-lic-000A".*;
    const salt = try buildLicenseSalt(alloc, "kinetib.prod", &lid);
    defer alloc.free(salt);
    try std.testing.expectEqualStrings("kinetib.prod:kinetib-lic-000A", salt);
}
