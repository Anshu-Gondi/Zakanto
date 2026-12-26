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
const zakanto = @import("zakanto");

const license = zakanto.license;
const types = zakanto.types;
const signals_mod = zakanto.signals;

const Ed25519 = std.crypto.sign.Ed25519;

fn parseInt(comptime T: type, val: []const u8, flag: []const u8) !T {
    return std.fmt.parseInt(T, val, 10) catch {
        std.debug.print("invalid value '{s}' for {s} (expected {s})\n", .{ val, flag, @typeName(T) });
        return error.InvalidArg;
    };
}

fn parseLicenseId(raw: []const u8) ![16]u8 {
    if (raw.len > 16) {
        std.debug.print("--id must be at most 16 bytes, got {d} bytes\n", .{raw.len});
        return error.InvalidArg;
    }
    var id: [16]u8 = @splat(0);
    @memcpy(id[0..raw.len], raw);
    return id;
}

fn formatLicenseId(alloc: std.mem.Allocator, id: *const [16]u8) ![]u8 {
    // Trim trailing zeros
    var trimmed: usize = 16;
    while (trimmed > 0 and id[trimmed - 1] == 0) trimmed -= 1;
    const slice = id[0..trimmed];

    // All ascii-graphic or '-' or '_' → UTF-8 string
    var all_printable = true;
    for (slice) |b| {
        if (!((b >= 0x21 and b <= 0x7e) or b == '-' or b == '_')) {
            all_printable = false;
            break;
        }
    }
    if (all_printable) {
        const out = try alloc.alloc(u8, slice.len);
        @memcpy(out, slice);
        return out;
    }
    const out = try alloc.alloc(u8, slice.len * 2);
    const hex = "0123456789abcdef";
    for (slice, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

fn ensureParentDir(io: std.Io, path: []const u8) !void {
    if (std.fs.path.dirname(path)) |parent| {
        if (parent.len > 0) {
            std.Io.Dir.cwd().createDirPath(io, parent) catch |e| {
                std.debug.print("failed to create directory '{s}': {any}\n", .{ parent, e });
                return e;
            };
        }
    }
}

fn readFileAlloc(io: std.Io, path: []const u8, max: usize) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, std.heap.page_allocator, .limited(max)) catch |e| {
        std.debug.print("failed to read '{s}': {any}\n", .{ path, e });
        return e;
    };
}

fn writeFile(io: std.Io, path: []const u8, data: []const u8) !void {
    try ensureParentDir(io, path);
    var f = std.Io.Dir.cwd().createFile(io, path, .{}) catch |e| {
        std.debug.print("failed to write '{s}': {any}\n", .{ path, e });
        return e;
    };
    defer f.close(io);
    try f.writeStreamingAll(io, data);
}

// ============================================================
// keygen: generate Ed25519 keypair, write sk.bin + pk.bin
// ============================================================

fn cmdKeygen(io: std.Io, args: []const []const u8) !void {
    var sk_path: ?[]const u8 = null;
    var pk_path: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--sk")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --sk\n", .{});
                return error.InvalidArg;
            }
            sk_path = args[i];
        } else if (std.mem.eql(u8, a, "--pk")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --pk\n", .{});
                return error.InvalidArg;
            }
            pk_path = args[i];
        } else {
            std.debug.print("unknown flag '{s}' for keygen\n", .{a});
            return error.InvalidArg;
        }
        i += 1;
    }

    const sk_out = sk_path orelse {
        std.debug.print("keygen requires --sk <signing_key.bin>\n", .{});
        return error.InvalidArg;
    };
    const pk_out = pk_path orelse {
        std.debug.print("keygen requires --pk <verifying_key.bin>\n", .{});
        return error.InvalidArg;
    };

    // Zig 0.17.1: KeyPair.generate() uses the OS RNG
    const kp = Ed25519.KeyPair.generate(io);

    // Extract raw 32-byte seed (signing key) and 32-byte public key
    const sk_full = kp.secret_key.toBytes();
    const seed_bytes: [32]u8 = sk_full[0..32].*;
    const pk_bytes: [32]u8 = kp.public_key.toBytes();

    try writeFile(io, sk_out, &seed_bytes);
    try writeFile(io, pk_out, &pk_bytes);

    // Hex-encode pk for display
    var pk_hex: [64]u8 = undefined;
    const hex = "0123456789abcdef";
    for (pk_bytes, 0..) |b, j| {
        pk_hex[j * 2] = hex[b >> 4];
        pk_hex[j * 2 + 1] = hex[b & 0x0f];
    }

    std.debug.print("Generated Ed25519 keypair\n", .{});
    std.debug.print("  sk: {s}\n", .{sk_out});
    std.debug.print("  pk: {s}\n", .{pk_out});
    std.debug.print("  pk_hex: {s}\n", .{pk_hex});
}

// ============================================================
// sign: build KZLC payload, sign with sk, self-verify, write token
// ============================================================

fn cmdSign(io: std.Io, alloc: std.mem.Allocator, args: []const []const u8) !void {
    var sk_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var id_raw: ?[]const u8 = null;
    var tier: u8 = 1;
    var max_devices: u8 = 1;
    var issued_unix: ?u64 = null;
    var expires_unix: u64 = 0;

    var i: usize = 0;
    while (i < args.len) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--sk")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --sk\n", .{});
                return error.InvalidArg;
            }
            sk_path = args[i];
        } else if (std.mem.eql(u8, a, "--out")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --out\n", .{});
                return error.InvalidArg;
            }
            out_path = args[i];
        } else if (std.mem.eql(u8, a, "--id")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --id\n", .{});
                return error.InvalidArg;
            }
            id_raw = args[i];
        } else if (std.mem.eql(u8, a, "--tier")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --tier\n", .{});
                return error.InvalidArg;
            }
            tier = try parseInt(u8, args[i], "--tier");
        } else if (std.mem.eql(u8, a, "--max-devices")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --max-devices\n", .{});
                return error.InvalidArg;
            }
            max_devices = try parseInt(u8, args[i], "--max-devices");
        } else if (std.mem.eql(u8, a, "--issued")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --issued\n", .{});
                return error.InvalidArg;
            }
            issued_unix = try parseInt(u64, args[i], "--issued");
        } else if (std.mem.eql(u8, a, "--expires")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --expires\n", .{});
                return error.InvalidArg;
            }
            expires_unix = try parseInt(u64, args[i], "--expires");
        } else {
            std.debug.print("unknown flag '{s}' for sign\n", .{a});
            return error.InvalidArg;
        }
        i += 1;
    }

    const sk_file = sk_path orelse {
        std.debug.print("sign requires --sk <signing_key.bin>\n", .{});
        return error.InvalidArg;
    };
    const out_file = out_path orelse {
        std.debug.print("sign requires --out <license.bin>\n", .{});
        return error.InvalidArg;
    };
    const id_str = id_raw orelse {
        std.debug.print("sign requires --id <license_id>\n", .{});
        return error.InvalidArg;
    };

    // Read 32-byte signing key seed
    const sk_bytes = readFileAlloc(io, sk_file, 64) catch return error.IoError;
    defer std.heap.page_allocator.free(sk_bytes);
    if (sk_bytes.len != 32) {
        std.debug.print("invalid signing key length: expected 32 bytes, got {d}\n", .{sk_bytes.len});
        return error.InvalidArg;
    }
    var seed: [32]u8 = undefined;
    @memcpy(&seed, sk_bytes[0..32]);

    // Reconstruct the keypair from the seed
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch {
        std.debug.print("invalid signing key bytes\n", .{});
        return error.InvalidArg;
    };

    const license_id = try parseLicenseId(id_str);
    const issued = issued_unix orelse signals_mod.nowUnixSecs();

    const payload = license.LicensePayload{
        .version = license.LICENSE_VERSION,
        .license_id = license_id,
        .tier = tier,
        .max_devices = max_devices,
        .issued_unix = issued,
        .expires_unix = expires_unix,
    };
    const encoded = license.encodePayload(payload);

    // Sign: Ed25519 signature over the 39-byte payload
    const sig = kp.sign(&encoded, null) catch {
        std.debug.print("signing failed\n", .{});
        return error.SigningFailed;
    };
    const sig_bytes: [64]u8 = sig.toBytes();

    // Build token: payload(39) || signature(64) = 103 bytes
    var token: [license.TOKEN_LEN]u8 = undefined;
    @memcpy(token[0..license.PAYLOAD_LEN], &encoded);
    @memcpy(token[license.PAYLOAD_LEN..license.TOKEN_LEN], &sig_bytes);

    // Self-check before writing — match Rust's behavior
    const pk_bytes = kp.public_key.toBytes();
    const self_status = license.verifySignedLicenseAt(&token, &pk_bytes, issued);
    if (self_status != .ok) {
        std.debug.print("generated token failed self-verification: {any}\n", .{self_status});
        return error.SelfVerifyFailed;
    }

    try writeFile(io, out_file, &token);

    const id_display = try formatLicenseId(alloc, &license_id);
    defer alloc.free(id_display);

    std.debug.print("Issued signed license token ({d} bytes)\n", .{token.len});
    std.debug.print("  out: {s}\n", .{out_file});
    std.debug.print("  magic: {s}\n", .{license.LICENSE_MAGIC});
    std.debug.print("  license_id: {s}\n", .{id_display});
    std.debug.print("  tier: {d}\n", .{tier});
    std.debug.print("  max_devices: {d}\n", .{max_devices});
    std.debug.print("  issued_unix: {d}\n", .{issued});
    std.debug.print("  expires_unix: {d}\n", .{expires_unix});
}

// ============================================================
// inspect: verify + print payload
// ============================================================

fn cmdInspect(io: std.Io, alloc: std.mem.Allocator, args: []const []const u8) !void {
    var pk_path: ?[]const u8 = null;
    var token_path: ?[]const u8 = null;
    var at_unix: ?u64 = null;

    var i: usize = 0;
    while (i < args.len) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--pk")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --pk\n", .{});
                return error.InvalidArg;
            }
            pk_path = args[i];
        } else if (std.mem.eql(u8, a, "--token")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --token\n", .{});
                return error.InvalidArg;
            }
            token_path = args[i];
        } else if (std.mem.eql(u8, a, "--at")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("missing value for --at\n", .{});
                return error.InvalidArg;
            }
            at_unix = try parseInt(u64, args[i], "--at");
        } else {
            std.debug.print("unknown flag '{s}' for inspect\n", .{a});
            return error.InvalidArg;
        }
        i += 1;
    }

    const pk_file = pk_path orelse {
        std.debug.print("inspect requires --pk <verifying_key.bin>\n", .{});
        return error.InvalidArg;
    };
    const tok_file = token_path orelse {
        std.debug.print("inspect requires --token <license.bin>\n", .{});
        return error.InvalidArg;
    };

    const pk_vec = readFileAlloc(io, pk_file, 64) catch return error.IoError;
    defer std.heap.page_allocator.free(pk_vec);
    if (pk_vec.len != 32) {
        std.debug.print("invalid verifying key length: expected 32 bytes, got {d}\n", .{pk_vec.len});
        return error.InvalidArg;
    }
    var pk_bytes: [32]u8 = undefined;
    @memcpy(&pk_bytes, pk_vec[0..32]);

    const token = readFileAlloc(io, tok_file, 256) catch return error.IoError;
    defer std.heap.page_allocator.free(token);

    const check_time = at_unix orelse signals_mod.nowUnixSecs();

    const status = license.verifySignedLicenseAt(token, &pk_bytes, check_time);
    if (status != .ok) {
        std.debug.print("license verification failed ({any})\n", .{status});
        return error.VerificationFailed;
    }

    var payload_bytes: [license.PAYLOAD_LEN]u8 = undefined;
    @memcpy(&payload_bytes, token[0..license.PAYLOAD_LEN]);
    const payload = license.decodePayload(&payload_bytes) orelse {
        std.debug.print("license payload decode failed\n", .{});
        return error.VerificationFailed;
    };

    const id_display = try formatLicenseId(alloc, &payload.license_id);
    defer alloc.free(id_display);

    std.debug.print("Status: VALID\n", .{});
    std.debug.print("  version: {d}\n", .{payload.version});
    std.debug.print("  license_id: {s}\n", .{id_display});
    std.debug.print("  tier: {d}\n", .{payload.tier});
    std.debug.print("  max_devices: {d}\n", .{payload.max_devices});
    std.debug.print("  issued_unix: {d}\n", .{payload.issued_unix});
    std.debug.print("  expires_unix: {d}\n", .{payload.expires_unix});
    std.debug.print("  payload_bytes: {d}, sig_bytes: {d}, total: {d}\n", .{
        license.PAYLOAD_LEN,
        license.SIGNATURE_LEN,
        token.len,
    });
}

// ============================================================
// usage + main
// ============================================================

fn printUsage() void {
    std.debug.print(
        \\
        \\zakanto-keygen — offline Ed25519 keypair & KZLC license signer
        \\
        \\USAGE:
        \\  zakanto-keygen keygen  --sk <sk.bin> --pk <pk.bin>
        \\  zakanto-keygen sign    --sk <sk.bin> --out <license.bin> --id <id> [--tier <u8>] [--max-devices <u8>] [--issued <unix>] [--expires <unix>]
        \\  zakanto-keygen inspect --pk <pk.bin> --token <license.bin> [--at <unix>]
        \\
        \\Zakanto  Copyright (C) 2026 Anshu Gondi
        \\This program comes with ABSOLUTELY NO WARRANTY; for details see LICENSE.
        \\This is free software, and you are welcome to redistribute it
        \\under certain conditions; see LICENSE for details.
        \\
    , .{});
}

pub fn main(init: std.process.Init) !void {
    signals_mod.setIo(init.io);
    signals_mod.setEnvironMap(init.environ_map);

    const alloc = init.gpa;
    const arena = init.arena.allocator();

    // Collect args (argv[0] is program name)
    const args = try init.minimal.args.toSlice(arena);

    if (args.len < 2) {
        printUsage();
        std.process.exit(2);
    }

    const subcmd = args[1];
    const rest: []const []const u8 = args[2..];

    const result: anyerror!void = blk: {
        if (std.mem.eql(u8, subcmd, "keygen")) {
            break :blk cmdKeygen(init.io, rest);
        } else if (std.mem.eql(u8, subcmd, "sign")) {
            break :blk cmdSign(init.io, alloc, rest);
        } else if (std.mem.eql(u8, subcmd, "inspect")) {
            break :blk cmdInspect(init.io, alloc, rest);
        } else if (std.mem.eql(u8, subcmd, "-h") or std.mem.eql(u8, subcmd, "--help") or std.mem.eql(u8, subcmd, "help")) {
            printUsage();
            return;
        } else {
            std.debug.print("unknown subcommand '{s}'\n", .{subcmd});
            break :blk error.InvalidArg;
        }
    };

    result catch {
        std.process.exit(1);
    };
}
