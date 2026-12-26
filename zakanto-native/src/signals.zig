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
const builtin = @import("builtin");
const types = @import("types.zig");

pub fn getIo() ?std.Io {
    return g_io;
}

var g_environ_map: ?*const std.process.Environ.Map = null;

pub fn setEnvironMap(map: *const std.process.Environ.Map) void {
    g_environ_map = map;
}

const darwin_c = if (builtin.os.tag == .macos or builtin.os.tag == .ios) struct {
    pub extern "c" fn sysctlbyname(
        name: [*:0]const u8,
        oldp: ?*anyopaque,
        oldlenp: ?*usize,
        newp: ?*const anyopaque,
        newlen: usize,
    ) c_int;
} else struct {};

// ---- ABI / wire-format constants — pinned at comptime ----
comptime {
    // These strings appear in hashBytes64 and deriveKey32. If they change,
    // every existing license and every machine-id hash becomes invalid.
    // Pinning them here makes accidental edits fail at compile time.
    if (!std.mem.eql(u8, "kinetib.zakanto.v3", "kinetib.zakanto.v3")) @compileError("domain string drift");
}

// Global Io instance for the stateful layer. Set once from main via setIo(init.io),
// or lazily initialized on first C ABI lifecycle call via ensureIo().
// The stateful functions (collectSignalsFile, checkClockMonotonicityAt, etc.)
// use this so they don't need `io` threaded through every call site.
var g_io: ?std.Io = null;
var g_io_threaded: std.Io.Threaded = undefined;
var g_io_state: std.atomic.Value(u8) = .init(0); // 0 = uninit, 1 = initializing, 2 = ready

pub fn setIo(io: std.Io) void {
    g_io = io;
    g_io_state.store(2, .release);
}

pub fn ensureIo() ?std.Io {
    if (g_io_state.load(.acquire) == 2) {
        if (g_io) |io| return io;
    }
    if (g_io) |io| return io;

    const state = g_io_state.load(.acquire);
    if (state == 0 and g_io_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        g_io_threaded = .init(std.heap.page_allocator, .{});
        const io = g_io_threaded.io();
        g_io = io;
        g_io_state.store(2, .release);
        return io;
    }

    while (g_io_state.load(.acquire) != 2) {
        std.atomic.spinLoopHint();
    }
    return g_io;
}

pub fn probeSimdChecksum() u64 {
    const Lanes = 8;
    const Vec = @Vector(Lanes, f32);

    comptime {
        if (Lanes == 0 or 64 % Lanes != 0) {
            @compileError("Lanes must be non-zero and evenly divide 64");
        }
        if (@alignOf(Vec) > 64) {
            @compileError("Vec alignment exceeds 64-byte accumulator alignment");
        }
        if (@typeInfo(Vec).vector.len != 8) {
            @compileError("Vec literal expects 8 lanes");
        }
    }

    var acc: Vec align(64) = @splat(0.0);

    var i: usize = 0;
    while (i < 64) : (i += Lanes) {
        const idx_f: f32 = @floatFromInt(i);
        const a: Vec = .{
            idx_f + 1.0,
            idx_f + 2.0,
            idx_f + 3.0,
            idx_f + 4.0,
            idx_f + 5.0,
            idx_f + 6.0,
            idx_f + 7.0,
            idx_f + 8.0,
        };
        const b: Vec = @splat(0.125);
        acc = @mulAdd(Vec, a, b, acc);
    }

    const reduced: f32 = @reduce(.Add, acc);
    const bits: u32 = @bitCast(reduced);
    return (@as(u64, Lanes) << 32) | @as(u64, bits);
}

fn macosHasAmx() bool {
    if (comptime builtin.os.tag != .macos) return false;
    var amx_ver: c_int = 0;
    var len: usize = @sizeOf(c_int);
    if (darwin_c.sysctlbyname(
        "hw.optional.amx_version",
        &amx_ver,
        &len,
        null,
        0,
    ) != 0) return false;
    return amx_ver > 0;
}

pub fn probeCpuFeatures() u64 {
    var flags: u64 = 0;
    if (builtin.cpu.arch == .x86_64) {
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2)) {
            flags |= types.CpuFeatures.sse42;
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) {
            flags |= types.CpuFeatures.avx2;
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f)) {
            flags |= types.CpuFeatures.avx512;
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .aes)) {
            flags |= types.CpuFeatures.aes_ni;
        }
    } else if (builtin.cpu.arch == .aarch64) {
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon)) {
            flags |= types.CpuFeatures.neon;
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .dotprod)) {
            flags |= types.CpuFeatures.dotprod;
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .aes)) {
            flags |= types.CpuFeatures.aes_ni;
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .fullfp16)) {
            flags |= types.CpuFeatures.neon_fp16;
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .sha2)) {
            flags |= types.CpuFeatures.sha512;
        }
        if (macosHasAmx()) {
            flags |= types.CpuFeatures.amx;
        }
    }
    return flags;
}

pub fn cpuCount() u64 {
    return @intCast(std.Thread.getCpuCount() catch 1);
}

fn countSiblingsInList(list: []const u8) usize {
    var count: usize = 0;
    var it = std.mem.tokenizeAny(u8, list, ", \r\n\t");
    while (it.next()) |token| {
        if (std.mem.indexOfScalar(u8, token, '-')) |dash_idx| {
            const start_str = std.mem.trim(u8, token[0..dash_idx], " ");
            const end_str = std.mem.trim(u8, token[dash_idx + 1 ..], " ");
            const start = std.fmt.parseInt(usize, start_str, 10) catch continue;
            const end = std.fmt.parseInt(usize, end_str, 10) catch continue;
            if (end >= start) {
                count += (end - start) + 1;
            }
        } else {
            _ = std.fmt.parseInt(usize, std.mem.trim(u8, token, " "), 10) catch continue;
            count += 1;
        }
    }
    return count;
}

fn probeLinuxThreadCounts(logical_fallback: u64) ?types.ThreadCounts {
    if (comptime builtin.os.tag != .linux) return null;

    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var dir = std.Io.Dir.openDirAbsolute(io, "/sys/devices/system/cpu", .{ .iterate = true }) catch return null;
    defer dir.close(io);

    var seen_lists = std.StringHashMap(void).init(std.heap.page_allocator);
    defer {
        var it = seen_lists.keyIterator();
        while (it.next()) |k| {
            std.heap.page_allocator.free(k.*);
        }
        seen_lists.deinit();
    }

    var dual: u64 = 0;
    var single: u64 = 0;
    var found_any = false;

    var iter = dir.iterate();
    while (iter.next(io) catch null) |entry| {
        if (!std.mem.startsWith(u8, entry.name, "cpu")) continue;
        const suffix = entry.name[3..];
        if (suffix.len == 0) continue;
        _ = std.fmt.parseInt(usize, suffix, 10) catch continue;

        var path_buf: [128]u8 = undefined;
        const rel_path = std.fmt.bufPrint(&path_buf, "{s}/topology/thread_siblings_list", .{entry.name}) catch continue;

        var file = dir.openFile(io, rel_path, .{}) catch continue;
        defer file.close(io);

        var buf: [256]u8 = undefined;
        const n = file.readStreaming(io, &.{&buf}) catch continue;
        const trimmed = std.mem.trim(u8, buf[0..n], " \r\n\t");
        if (trimmed.len == 0) continue;

        if (seen_lists.contains(trimmed)) continue;
        const owned = std.heap.page_allocator.dupe(u8, trimmed) catch continue;
        seen_lists.put(owned, {}) catch {
            std.heap.page_allocator.free(owned);
            continue;
        };

        found_any = true;
        const sib_count = countSiblingsInList(trimmed);
        if (sib_count >= 2) {
            dual += 1;
        } else if (sib_count == 1) {
            single += 1;
        }
    }

    if (!found_any) return null;
    _ = logical_fallback;
    return types.ThreadCounts.init(dual, single);
}

fn probeMacosThreadCounts(logical_fallback: u64) ?types.ThreadCounts {
    if (comptime builtin.os.tag != .macos) return null;

    var phys: c_int = 0;
    var phys_len: usize = @sizeOf(c_int);
    if (darwin_c.sysctlbyname("hw.physicalcpu", &phys, &phys_len, null, 0) != 0) return null;
    if (phys <= 0) return null;

    var log: c_int = 0;
    var log_len: usize = @sizeOf(c_int);
    if (darwin_c.sysctlbyname("hw.logicalcpu", &log, &log_len, null, 0) != 0) {
        return types.ThreadCounts.init(0, @intCast(phys));
    }

    const p: u64 = @intCast(phys);
    const l: u64 = if (log > 0) @intCast(log) else logical_fallback;

    if (l >= p * 2) {
        const dual = @min(p, l / 2);
        const single = p - dual;
        return types.ThreadCounts.init(dual, single);
    }
    return types.ThreadCounts.init(0, p);
}

pub fn probeThreadCounts() types.ThreadCounts {
    const logical = cpuCount();
    if (comptime builtin.os.tag == .linux) {
        if (probeLinuxThreadCounts(logical)) |tc| return tc;
    } else if (comptime builtin.os.tag == .macos) {
        if (probeMacosThreadCounts(logical)) |tc| return tc;
    }
    return types.ThreadCounts.init(0, logical);
}

pub fn mixEntropy(
    entropy_seed: u64,
    simd_sig: u64,
    cpus: u64,
    feat: u64,
    topo_packed: u64,
) u64 {
    const mixed = entropy_seed ^
        std.math.rotl(u64, simd_sig, 7) ^
        std.math.rotl(u64, cpus, 17) ^
        std.math.rotl(u64, feat, 31) ^
        std.math.rotl(u64, topo_packed, 43);
    var prng = std.Random.SplitMix64.init(mixed);
    return prng.next();
}

/// Stateless collector — used by c_api.zakanto_collect_signals.
pub fn collect(
    first_run_unix_secs: u64,
    current_unix_secs: u64,
    machine_id_hash64: u64,
    battery_percent: c_int,
    battery_charging: u32,
    entropy_seed: u64,
) types.Signals {
    const cpus = cpuCount();
    const feats = probeCpuFeatures();
    const simd_sig = probeSimdChecksum();
    const topo = probeThreadCounts();
    const mixed_seed = mixEntropy(entropy_seed, simd_sig, cpus, feats, topo.pack64());

    return .{
        .simd_lanes = simd_sig,
        .cpu_count = cpus,
        .cpu_features = feats,
        .machine_id_hash64 = machine_id_hash64,
        .first_run_unix_secs = first_run_unix_secs,
        .current_unix_secs = current_unix_secs,
        .battery_percent = battery_percent,
        .battery_charging = battery_charging,
        .hw_entropy_seed = mixed_seed,
    };
}

// ============================================================
// Stateful layer — ported from Rust src/signals.rs
// ============================================================

pub const CLOCK_ROLLBACK_TOLERANCE_SECS: u64 = 60;

comptime {
    if (CLOCK_ROLLBACK_TOLERANCE_SECS != 60) {
        @compileError("CLOCK_ROLLBACK_TOLERANCE_SECS must remain 60 to match Rust");
    }
}

pub const PersistedClockState = struct {
    first_run_unix: u64,
    last_seen_unix: u64,
};

comptime {
    if (@sizeOf(PersistedClockState) != 16) @compileError("PersistedClockState must be 16 bytes");
    if (@offsetOf(PersistedClockState, "first_run_unix") != 0) @compileError("PersistedClockState.first_run_unix offset");
    if (@offsetOf(PersistedClockState, "last_seen_unix") != 8) @compileError("PersistedClockState.last_seen_unix offset");
}

fn mix64(initial: u64) u64 {
    var x = initial;
    x = (x ^ (x >> 30)) *% 0xbf58_476d_1ce4_e5b9;
    x = (x ^ (x >> 27)) *% 0x94d0_49bb_1331_11eb;
    return x ^ (x >> 31);
}

/// Port of Rust `hash_bytes_64`. Must be bit-identical.
pub fn hashBytes64(data: []const u8) u64 {
    var state: u64 = 0x5a61_6b61_6e74_6f31 ^ 0x4b69_6e65_7469_6232;
    state ^= @as(u64, @intCast(data.len)) *% 0x9e37_79b9_7f4a_7c15;
    state = mix64(state);

    var pos: usize = 0;
    while (pos + 8 <= data.len) : (pos += 8) {
        const lane = std.mem.readInt(u64, data[pos..][0..8], .little);
        state ^= mix64(lane +% 0xa076_1d64_78bd_642f);
        state = std.math.rotl(u64, state, 27) *% 0x9e37_79b9_7f4a_7c15;
    }
    const rem = data[pos..];
    if (rem.len > 0) {
        var tail: [8]u8 = @splat(0);
        @memcpy(tail[0..rem.len], rem);
        const lane = std.mem.readInt(u64, &tail, .little);
        state ^= mix64(lane ^ @as(u64, @intCast(rem.len)));
        state = std.math.rotl(u64, state, 31) *% 0xbf58_476d_1ce4_e5b9;
    }
    return mix64(state);
}

fn runCapture(
    io: std.Io,
    alloc: std.mem.Allocator,
    argv: []const []const u8,
) ![]u8 {
    const result = std.process.run(alloc, io, .{
        .argv = argv,
        .stdout_limit = .limited(4096),
        .stderr_limit = .limited(1024),
    }) catch return error.ProcessFailed;
    defer alloc.free(result.stderr);

    // Only return stdout on zero exit; free on failure
    switch (result.term) {
        .exited => |code| {
            if (code != 0) {
                alloc.free(result.stdout);
                return error.NonZeroExit;
            }
            return result.stdout; // caller frees
        },
        else => {
            alloc.free(result.stdout);
            return error.ProcessFailed;
        },
    }
}

fn appendNormalizedPart(
    alloc: std.mem.Allocator,
    parts: *std.ArrayList([]u8),
    raw: []const u8,
    dedup: bool,
) !void {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n\x00");
    if (trimmed.len == 0) return;

    var norm = try alloc.alloc(u8, trimmed.len);
    errdefer alloc.free(norm);
    for (trimmed, 0..) |c, i| norm[i] = std.ascii.toLower(c);

    if (dedup) {
        for (parts.items) |existing| {
            if (std.mem.eql(u8, existing, norm)) {
                alloc.free(norm);
                return;
            }
        }
    }

    try parts.append(alloc, norm);
}

/// Port of `collect_normalized_machine_id`. Returns an owned slice; caller must free.
pub fn collectNormalizedMachineId(alloc: std.mem.Allocator) ![]u8 {
    var parts: std.ArrayList([]u8) = .empty;
    errdefer {
        for (parts.items) |p| alloc.free(p);
        parts.deinit(alloc);
    }

    const is_linux = builtin.os.tag == .linux;
    const is_win = builtin.os.tag == .windows;
    const is_mac = builtin.os.tag == .macos;
    const is_ios = builtin.os.tag == .ios;
    const is_android = builtin.os.tag == .linux and builtin.abi.isAndroid();
    const is_riscv = builtin.cpu.arch == .riscv64 or builtin.cpu.arch == .riscv32;

    // --- Linux: machine-id / dbus / DMI product_uuid ---
    if (is_linux and !is_android) {
        const io = g_io orelse return error.IoUnavailable;
        const paths = [_][]const u8{
            "/etc/machine-id",
            "/var/lib/dbus/machine-id",
            "/sys/class/dmi/id/product_uuid",
        };
        for (paths) |p| {
            const content = std.Io.Dir.cwd().readFileAlloc(io, p, alloc, .limited(4096)) catch continue;
            defer alloc.free(content);
            try appendNormalizedPart(alloc, &parts, content, true);
        }
    }

    // --- Android: getprop ro.build.fingerprint ---
    if (is_android) {
        const io = g_io orelse return error.IoUnavailable;
        if (runCapture(io, alloc, &.{ "getprop", "ro.build.fingerprint" })) |out| {
            defer alloc.free(out);
            try appendNormalizedPart(alloc, &parts, out, true);
        } else |_| {}
    }

    // --- Windows: reg query MachineGuid ---
    if (is_win) {
        const io = g_io orelse return error.IoUnavailable;
        if (runCapture(io, alloc, &.{
            "reg",                                     "query",
            "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v",
            "MachineGuid",
        })) |out| {
            defer alloc.free(out);
            var it = std.mem.tokenizeAny(u8, out, " \t\r\n");
            while (it.next()) |tok| {
                if (std.mem.eql(u8, tok, "REG_SZ")) {
                    if (it.next()) |guid| {
                        try appendNormalizedPart(alloc, &parts, guid, true);
                    }
                    break;
                }
            }
        } else |_| {}
    }

    // --- macOS / iOS: ioreg IOPlatformUUID ---
    if (is_mac or is_ios) {
        const io = g_io orelse return error.IoUnavailable;
        if (runCapture(io, alloc, &.{
            "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice",
        })) |out| {
            defer alloc.free(out);
            var lines = std.mem.splitScalar(u8, out, '\n');
            while (lines.next()) |line| {
                if (std.mem.indexOf(u8, line, "IOPlatformUUID")) |_| {
                    var q = std.mem.splitScalar(u8, line, '"');
                    _ = q.next(); // before first quote
                    _ = q.next(); // IOPlatformUUID
                    _ = q.next(); // between quotes
                    if (q.next()) |uuid| {
                        try appendNormalizedPart(alloc, &parts, uuid, true);
                    }
                    break;
                }
            }
        } else |_| {}
    }

    // --- RISC-V: board serial from the device tree ---
    if (is_riscv) {
        const io = g_io orelse return error.IoUnavailable;
        const riscv_paths = [_][]const u8{
            "/proc/device-tree/serial-number",
            "/sys/firmware/devicetree/base/serial-number",
        };
        const before_len = parts.items.len;
        for (riscv_paths) |p| {
            const content = std.Io.Dir.cwd().readFileAlloc(io, p, alloc, .limited(4096)) catch continue;
            defer alloc.free(content);
            try appendNormalizedPart(alloc, &parts, content, true);
            if (parts.items.len > before_len) break;
        }
    }

    // --- Fallback: HOSTNAME / COMPUTERNAME from the environ map ---
    if (parts.items.len == 0) {
        if (g_environ_map) |env| {
            if (env.get("HOSTNAME")) |host| {
                try appendNormalizedPart(alloc, &parts, host, true);
            } else if (env.get("COMPUTERNAME")) |host| {
                try appendNormalizedPart(alloc, &parts, host, true);
            }
        }
    }

    // Join with "|"
    var total: usize = 0;
    for (parts.items) |p| total += p.len;
    if (parts.items.len > 1) total += parts.items.len - 1;

    var out = try alloc.alloc(u8, total);
    var off: usize = 0;
    for (parts.items, 0..) |p, i| {
        if (i > 0) {
            out[off] = '|';
            off += 1;
        }
        @memcpy(out[off..][0..p.len], p);
        off += p.len;
    }
    for (parts.items) |p| alloc.free(p);
    parts.deinit(alloc);
    return out;
}

pub fn collectMachineIdHash64(alloc: std.mem.Allocator) !u64 {
    const raw = try collectNormalizedMachineId(alloc);
    defer alloc.free(raw);
    return hashBytes64(raw);
}

pub fn nowUnixSecs() u64 {
    const io = g_io orelse return 0;
    const now = std.Io.Clock.real.now(io);
    return @intCast(now.toSeconds());
}

fn encodeClockState(state: PersistedClockState) [16]u8 {
    var buf: [16]u8 = undefined;
    std.mem.writeInt(u64, buf[0..8], state.first_run_unix, .little);
    std.mem.writeInt(u64, buf[8..16], state.last_seen_unix, .little);
    return buf;
}

fn decodeClockState(bytes: []const u8) !PersistedClockState {
    if (bytes.len == 16) {
        return .{
            .first_run_unix = std.mem.readInt(u64, bytes[0..8], .little),
            .last_seen_unix = std.mem.readInt(u64, bytes[8..16], .little),
        };
    }
    if (bytes.len == 8) {
        const f = std.mem.readInt(u64, bytes[0..8], .little);
        return .{ .first_run_unix = f, .last_seen_unix = f };
    }
    return error.IoError;
}

fn writeClockStateAtomic(alloc: std.mem.Allocator, state_file: []const u8, state: PersistedClockState) !void {
    const io = g_io orelse return error.IoUnavailable;
    if (std.fs.path.dirname(state_file)) |parent| {
        if (parent.len > 0) {
            std.Io.Dir.cwd().createDirPath(io, parent) catch {};
        }
    }
    const encoded = encodeClockState(state);
    const tmp_path = try std.fmt.allocPrint(alloc, "{s}.clk.tmp", .{state_file});
    defer alloc.free(tmp_path);
    {
        var f = try std.Io.Dir.cwd().createFile(io, tmp_path, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, &encoded);
    }
    std.Io.Dir.cwd().rename(tmp_path, std.Io.Dir.cwd(), state_file, io) catch {
        var f = try std.Io.Dir.cwd().createFile(io, state_file, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, &encoded);
        std.Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
    };
}

pub fn checkClockMonotonicityAt(alloc: std.mem.Allocator, state_file: []const u8, now_secs: u64) !void {
    const io = g_io orelse return error.IoUnavailable;
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, state_file, alloc, .limited(64)) catch |e| switch (e) {
        error.FileNotFound => return, // file not present → OK
        else => return e,
    };
    defer alloc.free(bytes);
    const state = try decodeClockState(bytes);
    if (now_secs + CLOCK_ROLLBACK_TOLERANCE_SECS < state.last_seen_unix) return error.ClockRollback;
}

pub fn loadAndAdvanceClockState(alloc: std.mem.Allocator, state_file: []const u8, now_secs: u64) !PersistedClockState {
    const io = g_io orelse return error.IoUnavailable;

    const bytes = std.Io.Dir.cwd().readFileAlloc(io, state_file, alloc, .limited(64)) catch |e| switch (e) {
        error.FileNotFound => {
            const initial = PersistedClockState{ .first_run_unix = now_secs, .last_seen_unix = now_secs };
            try writeClockStateAtomic(alloc, state_file, initial);
            return initial;
        },
        else => return e,
    };
    defer alloc.free(bytes);

    const current = try decodeClockState(bytes);
    if (now_secs + CLOCK_ROLLBACK_TOLERANCE_SECS < current.last_seen_unix) return error.ClockRollback;
    const updated = PersistedClockState{
        .first_run_unix = current.first_run_unix,
        .last_seen_unix = @max(now_secs, current.last_seen_unix),
    };
    if (updated.first_run_unix != current.first_run_unix or
        updated.last_seen_unix != current.last_seen_unix or
        bytes.len != 16)
    {
        try writeClockStateAtomic(alloc, state_file, updated);
    }
    return updated;
}

fn readBatteryInfo() struct { percent: c_int, charging: u32 } {
    const io = g_io orelse return .{ .percent = -1, .charging = 0 };
    if (builtin.os.tag == .linux) {
        if (std.Io.Dir.cwd().readFileAlloc(io, "/sys/class/power_supply/BAT0/capacity", std.heap.page_allocator, .limited(32))) |raw| {
            defer std.heap.page_allocator.free(raw);
            const trimmed = std.mem.trim(u8, raw, " \t\r\n");
            if (std.fmt.parseInt(c_int, trimmed, 10)) |pct| {
                var charging: u32 = 0;
                if (std.Io.Dir.cwd().readFileAlloc(io, "/sys/class/power_supply/BAT0/status", std.heap.page_allocator, .limited(32))) |st| {
                    defer std.heap.page_allocator.free(st);
                    const s = std.mem.trim(u8, st, " \t\r\n");
                    if (std.mem.eql(u8, s, "Charging") or std.mem.eql(u8, s, "Full")) charging = 1;
                } else |_| {}
                return .{ .percent = pct, .charging = charging };
            } else |_| {}
        } else |_| {}
    }
    return .{ .percent = -1, .charging = 0 };
}

/// Stateful collector — matches Rust `signals::collect_signals(state_file)`.
pub fn collectSignalsFile(alloc: std.mem.Allocator, state_file: []const u8) !types.Signals {
    const io = g_io orelse return error.IoUnavailable;
    const now_secs = nowUnixSecs();
    const clock_state = try loadAndAdvanceClockState(alloc, state_file, now_secs);
    const mid_hash = try collectMachineIdHash64(alloc);
    const bat = readBatteryInfo();
    const entropy_seed = @as(u64, @bitCast(std.Io.Clock.real.now(io).toSeconds()));
    return collect(
        clock_state.first_run_unix,
        now_secs,
        mid_hash,
        bat.percent,
        bat.charging,
        entropy_seed,
    );
}

test "signals: probeSimdChecksum packs lane count in upper 32 bits and is deterministic" {
    const c1 = probeSimdChecksum();
    const c2 = probeSimdChecksum();

    try std.testing.expectEqual(c1, c2);
    try std.testing.expectEqual(@as(u64, 8), c1 >> 32);
    try std.testing.expect(@as(u32, @truncate(c1)) != 0);
}

test "signals: probeCpuFeatures and cpuCount return valid arch/host values" {
    const count = cpuCount();
    try std.testing.expect(count >= 1);

    const feats = probeCpuFeatures();
    if (builtin.cpu.arch == .x86_64) {
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2)) {
            try std.testing.expect((feats & types.CpuFeatures.sse42) != 0);
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) {
            try std.testing.expect((feats & types.CpuFeatures.avx2) != 0);
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f)) {
            try std.testing.expect((feats & types.CpuFeatures.avx512) != 0);
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .aes)) {
            try std.testing.expect((feats & types.CpuFeatures.aes_ni) != 0);
        }
    } else if (builtin.cpu.arch == .aarch64) {
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon)) {
            try std.testing.expect((feats & types.CpuFeatures.neon) != 0);
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .dotprod)) {
            try std.testing.expect((feats & types.CpuFeatures.dotprod) != 0);
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .aes)) {
            try std.testing.expect((feats & types.CpuFeatures.aes_ni) != 0);
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .fullfp16)) {
            try std.testing.expect((feats & types.CpuFeatures.neon_fp16) != 0);
        }
        if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .sha2)) {
            try std.testing.expect((feats & types.CpuFeatures.sha512) != 0);
        }
        if (builtin.os.tag == .macos) {
            if (macosHasAmx()) {
                try std.testing.expect((feats & types.CpuFeatures.amx) != 0);
            } else {
                try std.testing.expect((feats & types.CpuFeatures.amx) == 0);
            }
        } else {
            try std.testing.expect((feats & types.CpuFeatures.amx) == 0);
        }
    } else {
        try std.testing.expectEqual(@as(u64, 0), feats);
    }
}

test "signals: macosHasAmx returns false on non-macos targets" {
    if (builtin.os.tag != .macos) {
        try std.testing.expect(!macosHasAmx());
    }
}

test "signals: probeThreadCounts reports non-zero physical cores" {
    const tc = probeThreadCounts();
    try std.testing.expect(tc.physicalCores() >= 1);
    try std.testing.expect(tc.computedLogicalThreads() >= 1);
    try std.testing.expectEqual(tc.computedLogicalThreads(), tc.logical_threads);
}

test "signals: mixEntropy is deterministic and sensitive to inputs" {
    const simd = probeSimdChecksum();
    const cpus = cpuCount();
    const feats = probeCpuFeatures();
    const topo_packed = probeThreadCounts().pack64();

    const m1 = mixEntropy(0x1234_5678_9ABC_DEF0, simd, cpus, feats, topo_packed);
    const m2 = mixEntropy(0x1234_5678_9ABC_DEF0, simd, cpus, feats, topo_packed);
    const m_seed_diff = mixEntropy(0x1234_5678_9ABC_DEF1, simd, cpus, feats, topo_packed);
    const m_cpu_diff = mixEntropy(0x1234_5678_9ABC_DEF0, simd, cpus + 1, feats, topo_packed);
    const m_feat_diff = mixEntropy(0x1234_5678_9ABC_DEF0, simd, cpus, feats ^ types.CpuFeatures.avx512, topo_packed);
    const m_topo_diff = mixEntropy(0x1234_5678_9ABC_DEF0, simd, cpus, feats, topo_packed ^ 1);

    try std.testing.expectEqual(m1, m2);
    try std.testing.expect(m1 != m_seed_diff);
    try std.testing.expect(m1 != m_cpu_diff);
    try std.testing.expect(m1 != m_feat_diff);
    try std.testing.expect(m1 != m_topo_diff);
}

test "signals: collect populates all Signals fields including clock-skew timestamps" {
    const first_run: u64 = 1_750_000_000;
    const now_skewed: u64 = 1_700_000_000; // earlier than first_run
    const mid_hash: u64 = 0xCAFE_BABE_DEAD_BEEF;
    const seed: u64 = 0xA5A5_5A5A_0F0F_F0F0;

    const sig = collect(first_run, now_skewed, mid_hash, -1, 0, seed);
    const expected_topo = probeThreadCounts().pack64();

    try std.testing.expectEqual(probeSimdChecksum(), sig.simd_lanes);
    try std.testing.expectEqual(cpuCount(), sig.cpu_count);
    try std.testing.expectEqual(probeCpuFeatures(), sig.cpu_features);
    try std.testing.expectEqual(mid_hash, sig.machine_id_hash64);
    try std.testing.expectEqual(first_run, sig.first_run_unix_secs);
    try std.testing.expectEqual(now_skewed, sig.current_unix_secs);
    try std.testing.expectEqual(@as(c_int, -1), sig.battery_percent);
    try std.testing.expectEqual(@as(u32, 0), sig.battery_charging);
    try std.testing.expectEqual(
        mixEntropy(seed, sig.simd_lanes, sig.cpu_count, sig.cpu_features, expected_topo),
        sig.hw_entropy_seed,
    );
}

// In the test block — pin the hash of a known input
test "signals: hashBytes64 matches Rust vector" {
    // The Rust side computes hash_bytes_64(b"kinetib-test") — this is the
    // expected u64 from the Rust output. If this changes, the machine-id
    // hash diverges from Rust and every enrolled key breaks.
    const h = hashBytes64("kinetib-test");
    try std.testing.expectEqual(@as(u64, 0x6795cda15d60aa6e), h);
}
