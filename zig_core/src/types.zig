/// Types definition is done here
pub const Status = enum(c_int) {
    ok = 0,
    invalid_arg = 1,
    buffer_too_small = 2,
    io_error = 3,
    mismatch = 4,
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

test "types: Status enum values and statusCode helper" {
    const std = @import("std");

    try std.testing.expectEqual(@as(c_int, 0), @backingInt(Status.ok));
    try std.testing.expectEqual(@as(c_int, 1), @backingInt(Status.invalid_arg));
    try std.testing.expectEqual(@as(c_int, 2), @backingInt(Status.buffer_too_small));
    try std.testing.expectEqual(@as(c_int, 3), @backingInt(Status.io_error));
    try std.testing.expectEqual(@as(c_int, 4), @backingInt(Status.mismatch));

    try std.testing.expectEqual(@as(c_int, 0), statusCode(.ok));
    try std.testing.expectEqual(@as(c_int, 1), statusCode(.invalid_arg));
    try std.testing.expectEqual(@as(c_int, 2), statusCode(.buffer_too_small));
    try std.testing.expectEqual(@as(c_int, 3), statusCode(.io_error));
    try std.testing.expectEqual(@as(c_int, 4), statusCode(.mismatch));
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
