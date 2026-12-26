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

pub const KZSP_MAGIC = "KZSP";
pub const KZSR_MAGIC = "KZSR";
pub const VERSION: u8 = 1;

pub const KzspHeader = extern struct {
    magic: [4]u8,
    version: u8,
    salt: [16]u8,
    nonce: [24]u8,
};
pub const KzsrHeader = extern struct {
    magic: [4]u8,
    version: u8,
    ephemeral_pk: [32]u8,
    nonce: [24]u8,
};

comptime {
    if (@sizeOf(KzspHeader) != 45) @compileError("KzspHeader must be 45 bytes");
    if (@sizeOf(KzsrHeader) != 61) @compileError("KzsrHeader must be 61 bytes");
    if (@offsetOf(KzspHeader, "salt") != 5) @compileError("KzspHeader.salt offset");
    if (@offsetOf(KzsrHeader, "ephemeral_pk") != 5) @compileError("KzsrHeader.ephemeral_pk offset");
}

pub fn sealKzsp(
    io: std.Io,
    alloc: std.mem.Allocator,
    plaintext: []const u8,
    passphrase: []const u8,
    out_buf: []u8,
) !usize {
    const total = @sizeOf(KzspHeader) + plaintext.len + 16;
    if (out_buf.len < total) return error.BufferTooSmall;

    var header: KzspHeader = undefined;
    @memcpy(&header.magic, KZSP_MAGIC);
    header.version = VERSION;
    try io.randomSecure(&header.salt);
    try io.randomSecure(&header.nonce);

    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try std.crypto.pwhash.argon2.kdf(
        alloc,
        &key,
        passphrase,
        &header.salt,
        .{ .t = 3, .m = 65536, .p = 4 },
        .argon2id,
        io,
    );

    @memcpy(out_buf[0..@sizeOf(KzspHeader)], std.mem.asBytes(&header));
    const ct = out_buf[@sizeOf(KzspHeader) .. @sizeOf(KzspHeader) + plaintext.len];
    var tag: [16]u8 = undefined;
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.encrypt(
        ct,
        &tag,
        plaintext,
        std.mem.asBytes(&header),
        header.nonce,
        key,
    );
    @memcpy(out_buf[@sizeOf(KzspHeader) + plaintext.len ..][0..16], &tag);
    return total;
}

pub fn unsealKzsp(
    io: std.Io,
    alloc: std.mem.Allocator,
    sealed: []const u8,
    passphrase: []const u8,
    out_plaintext: []u8,
) !usize {
    if (sealed.len < @sizeOf(KzspHeader) + 16) return error.InvalidEnvelope;
    const header = std.mem.bytesToValue(KzspHeader, sealed[0..@sizeOf(KzspHeader)]);
    if (!std.mem.eql(u8, &header.magic, KZSP_MAGIC)) return error.InvalidMagic;
    if (header.version != VERSION) return error.UnsupportedVersion;

    const ct_len = sealed.len - @sizeOf(KzspHeader) - 16;
    if (out_plaintext.len < ct_len) return error.BufferTooSmall;

    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try std.crypto.pwhash.argon2.kdf(
        alloc,
        &key,
        passphrase,
        &header.salt,
        .{ .t = 3, .m = 65536, .p = 4 },
        .argon2id,
        io,
    );

    const ct = sealed[@sizeOf(KzspHeader) .. @sizeOf(KzspHeader) + ct_len];
    const tag = sealed[@sizeOf(KzspHeader) + ct_len ..][0..16];
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.decrypt(
        out_plaintext[0..ct_len],
        ct,
        tag.*,
        std.mem.asBytes(&header),
        header.nonce,
        key,
    ) catch |e| {
        std.crypto.secureZero(u8, out_plaintext[0..ct_len]);
        return e;
    };
    return ct_len;
}

pub fn sealKzsr(
    io: std.Io,
    recipient_pk: *const [32]u8,
    plaintext: []const u8,
    out_buf: []u8,
) !usize {
    const total = @sizeOf(KzsrHeader) + plaintext.len + 16;
    if (out_buf.len < total) return error.BufferTooSmall;

    const ephemeral = std.crypto.dh.X25519.KeyPair.generate(io);
    var header: KzsrHeader = undefined;
    @memcpy(&header.magic, KZSR_MAGIC);
    header.version = VERSION;
    header.ephemeral_pk = ephemeral.public_key;
    try io.randomSecure(&header.nonce);

    var shared: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &shared);
    shared = std.crypto.dh.X25519.scalarmult(ephemeral.secret_key, recipient_pk.*) catch return error.KeyExchangeFailed;

    const prk = std.crypto.kdf.hkdf.HkdfSha256.extract("kinetib.zakanto.kzsr.v1", &shared);
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    std.crypto.kdf.hkdf.HkdfSha256.expand(&key, "kinetib.zakanto.kzsr.v1", prk);

    @memcpy(out_buf[0..@sizeOf(KzsrHeader)], std.mem.asBytes(&header));
    const ct = out_buf[@sizeOf(KzsrHeader) .. @sizeOf(KzsrHeader) + plaintext.len];
    var tag: [16]u8 = undefined;
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.encrypt(ct, &tag, plaintext, std.mem.asBytes(&header), header.nonce, key);
    @memcpy(out_buf[@sizeOf(KzsrHeader) + plaintext.len ..][0..16], &tag);
    return total;
}

pub fn unsealKzsr(
    recipient_sk: *const [32]u8,
    sealed: []const u8,
    out_plaintext: []u8,
) !usize {
    if (sealed.len < @sizeOf(KzsrHeader) + 16) return error.InvalidEnvelope;
    const header = std.mem.bytesToValue(KzsrHeader, sealed[0..@sizeOf(KzsrHeader)]);
    if (!std.mem.eql(u8, &header.magic, KZSR_MAGIC)) return error.InvalidMagic;
    if (header.version != VERSION) return error.UnsupportedVersion;

    const ct_len = sealed.len - @sizeOf(KzsrHeader) - 16;
    if (out_plaintext.len < ct_len) return error.BufferTooSmall;

    var shared: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &shared);
    shared = std.crypto.dh.X25519.scalarmult(recipient_sk.*, header.ephemeral_pk) catch return error.KeyExchangeFailed;

    const prk = std.crypto.kdf.hkdf.HkdfSha256.extract("kinetib.zakanto.kzsr.v1", &shared);
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    std.crypto.kdf.hkdf.HkdfSha256.expand(&key, "kinetib.zakanto.kzsr.v1", prk);

    const ct = sealed[@sizeOf(KzsrHeader) .. @sizeOf(KzsrHeader) + ct_len];
    const tag = sealed[@sizeOf(KzsrHeader) + ct_len ..][0..16];
    std.crypto.aead.chacha_poly.XChaCha20Poly1305.decrypt(out_plaintext[0..ct_len], ct, tag.*, std.mem.asBytes(&header), header.nonce, key) catch |e| {
        std.crypto.secureZero(u8, out_plaintext[0..ct_len]);
        return e;
    };
    return ct_len;
}

test "encrypter: KZSP roundtrip" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const pt = "hello kinetib";
    var sealed_buf: [256]u8 = undefined;
    const n = try sealKzsp(io, alloc, pt, "passphrase", &sealed_buf);
    try std.testing.expectEqual(@as(usize, 45 + pt.len + 16), n);

    var pt_out: [256]u8 = undefined;
    const m = try unsealKzsp(io, alloc, sealed_buf[0..n], "passphrase", &pt_out);
    try std.testing.expectEqualStrings(pt, pt_out[0..m]);
}

test "encrypter: KZSP tamper rejects" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const pt = "hello";
    var sealed_buf: [256]u8 = undefined;
    const n = try sealKzsp(io, alloc, pt, "pw", &sealed_buf);
    sealed_buf[10] ^= 0x01;
    var pt_out: [256]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, unsealKzsp(io, alloc, sealed_buf[0..n], "pw", &pt_out));
}

test "encrypter: KZSP wrong passphrase rejects" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var sealed_buf: [256]u8 = undefined;
    const n = try sealKzsp(io, alloc, "x", "correct", &sealed_buf);
    var pt_out: [256]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, unsealKzsp(io, alloc, sealed_buf[0..n], "wrong", &pt_out));
}

test "encrypter: KZSR roundtrip" {
    const io = std.testing.io;
    const recipient = std.crypto.dh.X25519.KeyPair.generate(io);
    const recipient_pk = recipient.public_key;
    const recipient_sk = recipient.secret_key;

    const pt = "hello kinetib kzsr";
    var sealed_buf: [256]u8 = undefined;
    const n = try sealKzsr(io, &recipient_pk, pt, &sealed_buf);
    try std.testing.expectEqual(@as(usize, 61 + pt.len + 16), n);

    var pt_out: [256]u8 = undefined;
    const m = try unsealKzsr(&recipient_sk, sealed_buf[0..n], &pt_out);
    try std.testing.expectEqualStrings(pt, pt_out[0..m]);
}

test "encrypter: KZSR tamper rejects" {
    const io = std.testing.io;
    const recipient = std.crypto.dh.X25519.KeyPair.generate(io);
    const recipient_pk = recipient.public_key;
    const recipient_sk = recipient.secret_key;

    var sealed_buf: [256]u8 = undefined;
    const n = try sealKzsr(io, &recipient_pk, "hello", &sealed_buf);
    sealed_buf[10] ^= 0x01;
    var pt_out: [256]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, unsealKzsr(&recipient_sk, sealed_buf[0..n], &pt_out));
}
