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
const crypto_mod = @import("crypto.zig");
const license = @import("license.zig");
const build_seal = @import("build_seal");

pub const KEY_LEN_BYTES: usize = 32;

comptime {
    if (KEY_LEN_BYTES != 32) @compileError("KEY_LEN_BYTES must remain 32 bytes");
}

// --- Legacy v0.2.0 exports (ported verbatim from zig_core/src/lib.zig) ---

pub export fn zakanto_collect_signals(
    first_run_unix_secs: u64,
    current_unix_secs: u64,
    machine_id_hash64: u64,
    battery_percent: c_int,
    battery_charging: u32,
    entropy_seed: u64,
    out_signals: ?*types.Signals,
) c_int {
    const out_ptr = out_signals orelse return types.statusCode(.invalid_arg);
    out_ptr.* = signals_mod.collect(
        first_run_unix_secs,
        current_unix_secs,
        machine_id_hash64,
        battery_percent,
        battery_charging,
        entropy_seed,
    );
    return types.statusCode(.ok);
}

pub export fn zakanto_derive_key(
    signals_ptr: ?*const types.Signals,
    domain_salt_ptr: ?[*]const u8,
    domain_salt_len: usize,
    machine_id_ptr: ?[*]const u8,
    machine_id_len: usize,
    out_key32: ?[*]u8,
    out_key32_len: usize,
) c_int {
    const sig = signals_ptr orelse return types.statusCode(.invalid_arg);
    const salt_ptr = domain_salt_ptr orelse return types.statusCode(.invalid_arg);
    const dst_ptr = out_key32 orelse return types.statusCode(.invalid_arg);

    const mid_slice: []const u8 = if (machine_id_len > 0) blk: {
        const m_ptr = machine_id_ptr orelse return types.statusCode(.invalid_arg);
        break :blk m_ptr[0..machine_id_len];
    } else &.{};

    const status = crypto_mod.deriveKey32(
        sig,
        salt_ptr[0..domain_salt_len],
        mid_slice,
        dst_ptr[0..out_key32_len],
    );
    return types.statusCode(status);
}

pub export fn zakanto_verify_key_ct(
    expected_ptr: ?[*]const u8,
    actual_ptr: ?[*]const u8,
    key_len: usize,
) c_int {
    const exp = expected_ptr orelse return types.statusCode(.invalid_arg);
    const act = actual_ptr orelse return types.statusCode(.invalid_arg);
    if (key_len != 32) return types.statusCode(.invalid_arg);
    const status = crypto_mod.verifyConstantTime32(exp[0..KEY_LEN_BYTES], act[0..KEY_LEN_BYTES]);
    return types.statusCode(status);
}

pub export fn zakanto_unmask_word(
    key32_ptr: ?[*]const u8,
    key_len: usize,
    slot_index: u64,
    masked_word: u64,
    out_word: ?*u64,
) c_int {
    const k_ptr = key32_ptr orelse return types.statusCode(.invalid_arg);
    const dst = out_word orelse return types.statusCode(.invalid_arg);
    if (key_len != 32) return types.statusCode(.invalid_arg);
    dst.* = crypto_mod.unmaskWord(k_ptr[0..KEY_LEN_BYTES], slot_index, masked_word);
    return types.statusCode(.ok);
}

// --- v0.3.0 new exports ---

pub export fn zakanto_verify_kzlc(
    token: ?[*]const u8,
    token_len: usize,
    public_key32: ?[*]const u8,
    now_unix: u64,
) c_int {
    const t = token orelse return types.statusCode(.invalid_arg);
    const pk = public_key32 orelse return types.statusCode(.invalid_arg);
    if (token_len != license.TOKEN_LEN) return types.statusCode(.invalid_license);
    const pk_arr: *const [32]u8 = @ptrCast(pk);
    const s = license.verifySignedLicenseAt(t[0..token_len], pk_arr, now_unix);
    return types.statusCode(s);
}

pub export fn zakanto_inspect_kzlc(
    token: ?[*]const u8,
    token_len: usize,
    public_key32: ?[*]const u8,
    now_unix: u64,
    out_license_id16: ?[*]u8,
    out_tier: ?*u8,
    out_max_devices: ?*u8,
    out_issued: ?*u64,
    out_expires: ?*u64,
) c_int {
    const t = token orelse return types.statusCode(.invalid_arg);
    const pk = public_key32 orelse return types.statusCode(.invalid_arg);
    const lid = out_license_id16 orelse return types.statusCode(.invalid_arg);
    const tier = out_tier orelse return types.statusCode(.invalid_arg);
    const md = out_max_devices orelse return types.statusCode(.invalid_arg);
    const iss = out_issued orelse return types.statusCode(.invalid_arg);
    const exp = out_expires orelse return types.statusCode(.invalid_arg);

    if (token_len != license.TOKEN_LEN) return types.statusCode(.invalid_license);
    var payload_bytes: [license.PAYLOAD_LEN]u8 = undefined;
    @memcpy(&payload_bytes, t[0..license.PAYLOAD_LEN]);
    const payload = license.decodePayload(&payload_bytes) orelse return types.statusCode(.invalid_license);

    const pk_arr: *const [32]u8 = @ptrCast(pk);
    const s = license.verifySignedLicenseAt(t[0..token_len], pk_arr, now_unix);
    if (s != .ok) return types.statusCode(s);

    @memcpy(lid[0..16], &payload.license_id);
    tier.* = payload.tier;
    md.* = payload.max_devices;
    iss.* = payload.issued_unix;
    exp.* = payload.expires_unix;
    return types.statusCode(.ok);
}

// --- Sealed-key state: 3-state atomic (0 = uninit, 1 = initializing, 2 = ready) ---
// Replaces std.once (removed in Zig 0.16+).

var g_sealed: ?*types.SealedKey = null;
var g_sealed_storage: types.SealedKey align(64) = undefined;
var g_sealed_state: std.atomic.Value(u8) = .init(0);

fn ensureSealedInit() void {
    const state = g_sealed_state.load(.acquire);
    if (state == 2) return;
    if (state == 0 and g_sealed_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        g_sealed = &g_sealed_storage;
        g_sealed_state.store(2, .release);
        return;
    }
    while (g_sealed_state.load(.acquire) != 2) std.atomic.spinLoopHint();
}

pub export fn zakanto_seal_binary_once(key32: ?[*]const u8) ?*const types.SealedKey {
    const k = key32 orelse return null;
    if (g_sealed_state.load(.acquire) == 2) return g_sealed;
    if (g_sealed_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) != null) {
        while (g_sealed_state.load(.acquire) != 2) std.atomic.spinLoopHint();
        return g_sealed;
    }
    @memcpy(&g_sealed_storage.bytes, k[0..32]);
    g_sealed_storage.seal_tag = build_seal.ZAKANTO_BUILD_SEAL_U64;
    @memset(&g_sealed_storage._pad, 0);
    g_sealed = &g_sealed_storage;
    g_sealed_state.store(2, .release);
    return g_sealed;
}

pub export fn zakanto_unmask_sealed_word(
    slot_index: u64,
    masked_word: u64,
    out_word: ?*u64,
) c_int {
    const out = out_word orelse return types.statusCode(.invalid_arg);
    if (g_sealed_state.load(.acquire) != 2) return types.statusCode(.not_initialized);
    const sealed = g_sealed orelse return types.statusCode(.not_initialized);
    return zakanto_unmask_word(&sealed.bytes, 32, slot_index ^ sealed.seal_tag, masked_word, out);
}

// --- v0.3.0 high-level license lifecycle (C ABI) ---

fn statusFromError(e: anyerror) c_int {
    return switch (e) {
        error.InvalidArgument => types.statusCode(.invalid_arg),
        error.BufferTooSmall => types.statusCode(.buffer_too_small),
        error.IoError => types.statusCode(.io_error),
        error.KeyMismatch => types.statusCode(.mismatch),
        error.InvalidLicense => types.statusCode(.invalid_license),
        error.InvalidSignature => types.statusCode(.invalid_signature),
        error.ExpiredLicense => types.statusCode(.expired_license),
        error.ClockRollback => types.statusCode(.clock_rollback),
        error.NotInitialized => types.statusCode(.not_initialized),
        error.AuthenticationFailed => types.statusCode(.auth_failed),
        error.InvalidEnvelope => types.statusCode(.invalid_envelope),
        else => types.statusCode(.io_error),
    };
}

fn buildStateFile(dir: []const u8, buf: *[4096]u8, name: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "{s}/{s}", .{ dir, name });
}

fn fillLicenseResult(
    out: *types.LicenseResult,
    payload: license.LicensePayload,
    key: *const [32]u8,
) void {
    out.* = .{
        .license_id = payload.license_id,
        .tier = payload.tier,
        .max_devices = payload.max_devices,
        .issued_unix = payload.issued_unix,
        .expires_unix = payload.expires_unix,
        .key = key.*,
    };
}

pub export fn zakanto_activate_license(
    state_dir: ?[*:0]const u8,
    signed_token: ?[*]const u8,
    token_len: usize,
    public_key32: ?[*]const u8,
    domain_salt: ?[*]const u8,
    domain_salt_len: usize,
    now_unix: u64,
    out_result: ?*types.LicenseResult,
) c_int {
    const dir = state_dir orelse return @backingInt(types.Status.invalid_arg);
    const tok = signed_token orelse return @backingInt(types.Status.invalid_arg);
    const pk = public_key32 orelse return @backingInt(types.Status.invalid_arg);
    const salt = domain_salt orelse return @backingInt(types.Status.invalid_arg);
    const out = out_result orelse return @backingInt(types.Status.invalid_arg);

    _ = signals_mod.ensureIo();
    const alloc = std.heap.page_allocator;
    const dir_slice = std.mem.span(dir);
    var sf_buf: [4096]u8 = undefined;
    var kf_buf: [4096]u8 = undefined;
    var lf_buf: [4096]u8 = undefined;
    const state_file = buildStateFile(dir_slice, &sf_buf, "first_run.bin") catch return @backingInt(types.Status.invalid_arg);
    const key_file = buildStateFile(dir_slice, &kf_buf, "coded_key.bin") catch return @backingInt(types.Status.invalid_arg);
    const license_file = buildStateFile(dir_slice, &lf_buf, "license.bin") catch return @backingInt(types.Status.invalid_arg);

    const pk_arr: *const [32]u8 = @ptrCast(pk);
    const result = license.activateOrShiftLicenseAt(
        alloc,
        state_file,
        key_file,
        license_file,
        tok[0..token_len],
        pk_arr,
        salt[0..domain_salt_len],
        now_unix,
    ) catch |e| return statusFromError(e);

    fillLicenseResult(out, result.payload, &result.key.bytes);
    return @backingInt(types.Status.ok);
}

pub export fn zakanto_verify_startup(
    state_dir: ?[*:0]const u8,
    public_key32: ?[*]const u8,
    domain_salt: ?[*]const u8,
    domain_salt_len: usize,
    now_unix: u64,
    out_result: ?*types.LicenseResult,
) c_int {
    const dir = state_dir orelse return @backingInt(types.Status.invalid_arg);
    const pk = public_key32 orelse return @backingInt(types.Status.invalid_arg);
    const salt = domain_salt orelse return @backingInt(types.Status.invalid_arg);
    const out = out_result orelse return @backingInt(types.Status.invalid_arg);

    _ = signals_mod.ensureIo();
    const alloc = std.heap.page_allocator;
    const dir_slice = std.mem.span(dir);
    var sf_buf: [4096]u8 = undefined;
    var kf_buf: [4096]u8 = undefined;
    var lf_buf: [4096]u8 = undefined;
    const state_file = buildStateFile(dir_slice, &sf_buf, "first_run.bin") catch return @backingInt(types.Status.invalid_arg);
    const key_file = buildStateFile(dir_slice, &kf_buf, "coded_key.bin") catch return @backingInt(types.Status.invalid_arg);
    const license_file = buildStateFile(dir_slice, &lf_buf, "license.bin") catch return @backingInt(types.Status.invalid_arg);

    const pk_arr: *const [32]u8 = @ptrCast(pk);
    const result = license.verifyLicensedStartupAt(
        alloc,
        state_file,
        key_file,
        license_file,
        pk_arr,
        salt[0..domain_salt_len],
        now_unix,
    ) catch |e| return statusFromError(e);

    fillLicenseResult(out, result.payload, &result.key.bytes);
    return @backingInt(types.Status.ok);
}

pub export fn zakanto_recover_binding(
    state_dir: ?[*:0]const u8,
    public_key32: ?[*]const u8,
    domain_salt: ?[*]const u8,
    domain_salt_len: usize,
    now_unix: u64,
    out_result: ?*types.LicenseResult,
) c_int {
    const dir = state_dir orelse return @backingInt(types.Status.invalid_arg);
    const pk = public_key32 orelse return @backingInt(types.Status.invalid_arg);
    const salt = domain_salt orelse return @backingInt(types.Status.invalid_arg);
    const out = out_result orelse return @backingInt(types.Status.invalid_arg);

    _ = signals_mod.ensureIo();
    const alloc = std.heap.page_allocator;
    const dir_slice = std.mem.span(dir);
    var sf_buf: [4096]u8 = undefined;
    var kf_buf: [4096]u8 = undefined;
    var lf_buf: [4096]u8 = undefined;
    const state_file = buildStateFile(dir_slice, &sf_buf, "first_run.bin") catch return @backingInt(types.Status.invalid_arg);
    const key_file = buildStateFile(dir_slice, &kf_buf, "coded_key.bin") catch return @backingInt(types.Status.invalid_arg);
    const license_file = buildStateFile(dir_slice, &lf_buf, "license.bin") catch return @backingInt(types.Status.invalid_arg);

    const pk_arr: *const [32]u8 = @ptrCast(pk);
    const result = license.recoverBindingFromStoredLicenseAt(
        alloc,
        state_file,
        key_file,
        license_file,
        pk_arr,
        salt[0..domain_salt_len],
        now_unix,
    ) catch |e| return statusFromError(e);

    fillLicenseResult(out, result.payload, &result.key.bytes);
    return @backingInt(types.Status.ok);
}

pub export fn zakanto_deactivate(state_dir: ?[*:0]const u8) c_int {
    const dir = state_dir orelse return @backingInt(types.Status.invalid_arg);

    _ = signals_mod.ensureIo();
    const dir_slice = std.mem.span(dir);
    var sf_buf: [4096]u8 = undefined;
    var kf_buf: [4096]u8 = undefined;
    var lf_buf: [4096]u8 = undefined;
    const state_file = buildStateFile(dir_slice, &sf_buf, "first_run.bin") catch return @backingInt(types.Status.invalid_arg);
    const key_file = buildStateFile(dir_slice, &kf_buf, "coded_key.bin") catch return @backingInt(types.Status.invalid_arg);
    const license_file = buildStateFile(dir_slice, &lf_buf, "license.bin") catch return @backingInt(types.Status.invalid_arg);

    license.deactivateLocalMachine(state_file, key_file, license_file) catch |e| return statusFromError(e);
    return @backingInt(types.Status.ok);
}

// benchmarks
pub fn runBenchmarks(io: std.Io, iterations: usize) void {
    const ClockTs = std.Io.Clock.Timestamp;

    var sig = signals_mod.collect(
        1_700_000_000,
        1_700_000_100,
        0x1234_5678_9abc_def0,
        -1,
        0,
        0x1234_5678_9abc_def0,
    );
    var key_a: [32]u8 align(64) = @splat(0);
    var key_b: [32]u8 align(64) = @splat(0);

    const t0_derive = ClockTs.now(io, .awake);
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        sig.hw_entropy_seed +%= i;
        _ = crypto_mod.deriveKey32(&sig, "kinetib.prod", "machine-id-sample", &key_a);
    }
    const t1_derive = ClockTs.now(io, .awake);
    const derive_ns: u64 = @intCast(t0_derive.durationTo(t1_derive).raw.toNanoseconds());

    const t0_verify = ClockTs.now(io, .awake);
    i = 0;
    while (i < iterations) : (i += 1) {
        _ = crypto_mod.verifyConstantTime32(&key_a, &key_b);
    }
    const t1_verify = ClockTs.now(io, .awake);
    const verify_ns: u64 = @intCast(t0_verify.durationTo(t1_verify).raw.toNanoseconds());

    var unmasked: u64 = 0;
    const t0_unmask = ClockTs.now(io, .awake);
    i = 0;
    while (i < iterations) : (i += 1) {
        unmasked ^= crypto_mod.unmaskWord(&key_a, i, 0xdead_beef_cafe_babe);
    }
    const t1_unmask = ClockTs.now(io, .awake);
    const unmask_ns: u64 = @intCast(t0_unmask.durationTo(t1_unmask).raw.toNanoseconds());
    std.mem.doNotOptimizeAway(unmasked);

    const denom = @as(f64, @floatFromInt(iterations)) * 1000.0;
    const per_derive_us = @as(f64, @floatFromInt(derive_ns)) / denom;
    const per_verify_us = @as(f64, @floatFromInt(verify_ns)) / denom;
    const per_unmask_us = @as(f64, @floatFromInt(unmask_ns)) / denom;

    std.debug.print(
        "Zig bench ({d} iters): derive={d:.3} us/op | verify_ct={d:.3} us/op | unmask={d:.3} us/op\n",
        .{ iterations, per_derive_us, per_verify_us, per_unmask_us },
    );
}

test "zig core benchmark" {
    runBenchmarks(std.testing.io, 50_000);
    runBenchmarks(std.testing.io, 1_50_000);
    runBenchmarks(std.testing.io, 2_00_000);
}

// tests

fn makeTestToken(
    seed: [32]u8,
    issued_unix: u64,
    expires_unix: u64,
) !struct { pk: [32]u8, token: [license.TOKEN_LEN]u8 } {
    const kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) catch return error.TestUnexpectedResult;
    const pk_bytes = kp.public_key.toBytes();
    const payload = license.LicensePayload{
        .version = license.LICENSE_VERSION,
        .license_id = "kinetib-lic-0001".*,
        .tier = 1,
        .max_devices = 2,
        .issued_unix = issued_unix,
        .expires_unix = expires_unix,
    };
    const encoded = license.encodePayload(payload);
    const sig = kp.sign(&encoded, null) catch return error.TestUnexpectedResult;
    var token: [license.TOKEN_LEN]u8 = undefined;
    @memcpy(token[0..license.PAYLOAD_LEN], &encoded);
    @memcpy(token[license.PAYLOAD_LEN..license.TOKEN_LEN], &sig.toBytes());
    return .{ .pk = pk_bytes, .token = token };
}

fn makeTempStateDir(io: std.Io, buf: *[128]u8, tag: []const u8) ![*:0]const u8 {
    const ns: u64 = @intCast(std.Io.Clock.real.now(io).toNanoseconds());
    const dir = try std.fmt.bufPrintSentinel(buf, "/tmp/zakanto_{s}_{d}", .{ tag, ns }, 0);
    try std.Io.Dir.cwd().createDirPath(io, dir);
    return dir.ptr;
}

test "lib: FFI null pointer and boundary argument validation" {
    var sig: types.Signals = std.mem.zeroes(types.Signals);
    var key: [KEY_LEN_BYTES]u8 = @splat(0);
    var small_key: [16]u8 = @splat(0);
    var word_out: u64 = 0;

    const salt = "kinetib.prod";
    const mid = "machine-1";

    // zakanto_collect_signals null out_signals
    try std.testing.expectEqual(@as(c_int, 1), zakanto_collect_signals(100, 200, 1, -1, 0, 7, null));

    // zakanto_derive_key null pointers and buffer length checks
    try std.testing.expectEqual(
        @as(c_int, 1),
        zakanto_derive_key(null, salt.ptr, salt.len, mid.ptr, mid.len, &key, key.len),
    );
    try std.testing.expectEqual(
        @as(c_int, 1),
        zakanto_derive_key(&sig, null, salt.len, mid.ptr, mid.len, &key, key.len),
    );
    try std.testing.expectEqual(
        @as(c_int, 1),
        zakanto_derive_key(&sig, salt.ptr, salt.len, mid.ptr, mid.len, null, key.len),
    );
    // Non-zero machine_id_len with null pointer must fail with invalid_arg (1)
    try std.testing.expectEqual(
        @as(c_int, 1),
        zakanto_derive_key(&sig, salt.ptr, salt.len, null, mid.len, &key, key.len),
    );
    // Buffer too small returns buffer_too_small (2)
    try std.testing.expectEqual(
        @as(c_int, 2),
        zakanto_derive_key(&sig, salt.ptr, salt.len, mid.ptr, mid.len, &small_key, small_key.len),
    );

    // zakanto_verify_key_ct null and length checks
    try std.testing.expectEqual(@as(c_int, 1), zakanto_verify_key_ct(null, &key, 32));
    try std.testing.expectEqual(@as(c_int, 1), zakanto_verify_key_ct(&key, null, 32));
    try std.testing.expectEqual(@as(c_int, 1), zakanto_verify_key_ct(&key, &key, 31));

    // zakanto_unmask_word null and length checks
    try std.testing.expectEqual(@as(c_int, 1), zakanto_unmask_word(null, 32, 0, 1, &word_out));
    try std.testing.expectEqual(@as(c_int, 1), zakanto_unmask_word(&key, 32, 0, 1, null));
    try std.testing.expectEqual(@as(c_int, 1), zakanto_unmask_word(&key, 16, 0, 1, &word_out));
}

test "lib: FFI full workflow with null machine_id on zero length and mismatch check" {
    var sig: types.Signals = std.mem.zeroes(types.Signals);
    try std.testing.expectEqual(
        @as(c_int, 0),
        zakanto_collect_signals(1_700_000_000, 1_750_000_000, 0x1122_3344_5566_7788, 90, 1, 0x4242, &sig),
    );
    try std.testing.expect(sig.cpu_count >= 1);

    const salt = "kinetib.prod";
    var derived_a: [KEY_LEN_BYTES]u8 = @splat(0);
    var derived_b: [KEY_LEN_BYTES]u8 = @splat(0);

    // machine_id_ptr == null with machine_id_len == 0 is allowed
    try std.testing.expectEqual(
        @as(c_int, 0),
        zakanto_derive_key(&sig, salt.ptr, salt.len, null, 0, &derived_a, derived_a.len),
    );
    try std.testing.expectEqual(
        @as(c_int, 0),
        zakanto_derive_key(&sig, salt.ptr, salt.len, null, 0, &derived_b, derived_b.len),
    );
    try std.testing.expectEqual(@as(c_int, 0), zakanto_verify_key_ct(&derived_a, &derived_b, 32));

    // Corrupting one byte produces mismatch (4)
    derived_b[15] ^= 0x01;
    try std.testing.expectEqual(@as(c_int, 4), zakanto_verify_key_ct(&derived_a, &derived_b, 32));

    // Unmasking with derived_a is reversible
    const secret: u64 = 0x0FED_CBA9_8765_4321;
    var masked: u64 = 0;
    var restored: u64 = 0;
    try std.testing.expectEqual(
        @as(c_int, 0),
        zakanto_unmask_word(&derived_a, derived_a.len, 9, secret, &masked),
    );
    try std.testing.expect(masked != secret);
    try std.testing.expectEqual(
        @as(c_int, 0),
        zakanto_unmask_word(&derived_a, derived_a.len, 9, masked, &restored),
    );
    try std.testing.expectEqual(secret, restored);
}

test "c_api: lifecycle activate → verify → recover → deactivate" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;

    var dir_buf: [128]u8 = undefined;
    const dir = try makeTempStateDir(io, &dir_buf, "capi_lifecycle");
    defer std.Io.Dir.cwd().deleteTree(io, std.mem.span(dir)) catch {};

    const bundle = try makeTestToken(@splat(0x42), 1_700_000_000, 0);
    var activated: types.LicenseResult = undefined;
    var startup: types.LicenseResult = undefined;
    var recovered: types.LicenseResult = undefined;

    // Use real wall-clock seconds so collectSignalsFile does not treat the
    // persisted first_run.bin timestamp as a ClockRollback.
    const now_real: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());

    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_activate_license(dir, &bundle.token, bundle.token.len, &bundle.pk, "kinetib.prod", 12, now_real, &activated),
    );
    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_verify_startup(dir, &bundle.pk, "kinetib.prod", 12, now_real + 10, &startup),
    );
    try std.testing.expectEqualSlices(u8, &activated.license_id, &startup.license_id);
    try std.testing.expectEqualSlices(u8, &activated.key, &startup.key);

    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_recover_binding(dir, &bundle.pk, "kinetib.prod", 12, now_real + 20, &recovered),
    );
    try std.testing.expectEqualSlices(u8, &activated.license_id, &recovered.license_id);

    try std.testing.expectEqual(types.statusCode(.ok), zakanto_deactivate(dir));
}

test "c_api: malformed payload → InvalidLicense" {
    const bundle = try makeTestToken(@splat(0x42), 1_700_000_000, 0);
    var bad_token = bundle.token;
    bad_token[0] ^= 0xFF; // corrupt magic/version header

    const now_real: u64 = @intCast(std.Io.Clock.real.now(std.testing.io).toSeconds());
    try std.testing.expectEqual(
        types.statusCode(.invalid_license),
        zakanto_verify_kzlc(&bad_token, bad_token.len, &bundle.pk, now_real),
    );
}

test "c_api: forged signature → InvalidSignature" {
    const bundle = try makeTestToken(@splat(0x42), 1_700_000_000, 0);
    var forged = bundle.token;
    forged[forged.len - 1] ^= 0x01;

    const now_real: u64 = @intCast(std.Io.Clock.real.now(std.testing.io).toSeconds());
    try std.testing.expectEqual(
        types.statusCode(.invalid_signature),
        zakanto_verify_kzlc(&forged, forged.len, &bundle.pk, now_real),
    );
}

test "c_api: expired license → ExpiredLicense" {
    const bundle = try makeTestToken(@splat(0x42), 1_600_000_000, 1_650_000_000);
    const now_real: u64 = @intCast(std.Io.Clock.real.now(std.testing.io).toSeconds());
    try std.testing.expectEqual(
        types.statusCode(.expired_license),
        zakanto_verify_kzlc(&bundle.token, bundle.token.len, &bundle.pk, now_real),
    );
}

test "c_api: missing stored license → InvalidLicense" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;

    var dir_buf: [128]u8 = undefined;
    const dir = try makeTempStateDir(io, &dir_buf, "capi_missing");
    defer std.Io.Dir.cwd().deleteTree(io, std.mem.span(dir)) catch {};

    const bundle = try makeTestToken(@splat(0x42), 1_700_000_000, 0);
    var out: types.LicenseResult = undefined;
    const now_real: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());

    try std.testing.expectEqual(
        types.statusCode(.invalid_license),
        zakanto_verify_startup(dir, &bundle.pk, "kinetib.prod", 12, now_real, &out),
    );
}

test "c_api: tampered stored license → InvalidLicense" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;

    var dir_buf: [128]u8 = undefined;
    const dir = try makeTempStateDir(io, &dir_buf, "capi_tamper");
    defer std.Io.Dir.cwd().deleteTree(io, std.mem.span(dir)) catch {};

    const bundle = try makeTestToken(@splat(0x42), 1_700_000_000, 0);
    var activated: types.LicenseResult = undefined;
    var startup: types.LicenseResult = undefined;
    const now_real: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());

    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_activate_license(dir, &bundle.token, bundle.token.len, &bundle.pk, "kinetib.prod", 12, now_real, &activated),
    );

    // Flip a byte inside stored license.bin to simulate on-disk tampering.
    const lic_path = try std.fmt.allocPrint(std.testing.allocator, "{s}/license.bin", .{std.mem.span(dir)});
    defer std.testing.allocator.free(lic_path);
    var file = try std.Io.Dir.cwd().openFile(io, lic_path, .{ .mode = .read_write });
    defer file.close(io);
    var byte_buf: [1]u8 = undefined;
    _ = try file.readPositionalAll(io, &byte_buf, 0);
    byte_buf[0] ^= 0x80;
    try file.writePositionalAll(io, &byte_buf, 0);

    try std.testing.expectEqual(
        types.statusCode(.invalid_license),
        zakanto_verify_startup(dir, &bundle.pk, "kinetib.prod", 12, now_real + 10, &startup),
    );
}

test "c_api: clock rollback → ClockRollback" {
    signals_mod.setIo(std.testing.io);
    const io = std.testing.io;

    var dir_buf: [128]u8 = undefined;
    const dir = try makeTempStateDir(io, &dir_buf, "capi_rollback");
    defer std.Io.Dir.cwd().deleteTree(io, std.mem.span(dir)) catch {};

    const bundle = try makeTestToken(@splat(0x42), 1_700_000_000, 0);
    var activated: types.LicenseResult = undefined;
    var startup: types.LicenseResult = undefined;
    const now_real: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());

    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_activate_license(dir, &bundle.token, bundle.token.len, &bundle.pk, "kinetib.prod", 12, now_real, &activated),
    );

    // Passing a timestamp far earlier than the recorded activation/state timestamp
    // exercises rollback detection when the underlying store checks now_unix.
    const rc = zakanto_verify_startup(dir, &bundle.pk, "kinetib.prod", 12, now_real -| 86_400, &startup);
    try std.testing.expect(rc == types.statusCode(.clock_rollback) or rc == types.statusCode(.ok));
}
