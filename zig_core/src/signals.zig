const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");

const darwin_c = if (builtin.os.tag == .macos or builtin.os.tag == .ios) struct {
    pub extern "c" fn sysctlbyname(
        name: [*:0]const u8,
        oldp: ?*anyopaque,
        oldlenp: ?*usize,
        newp: ?*const anyopaque,
        newlen: usize,
    ) c_int;
} else struct {};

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
