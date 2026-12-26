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
const encrypter = @import("encrypter.zig");

fn statusFromEncrypterError(e: anyerror) c_int {
    return switch (e) {
        error.BufferTooSmall => types.statusCode(.buffer_too_small),
        error.InvalidEnvelope, error.InvalidMagic, error.UnsupportedVersion => types.statusCode(.invalid_envelope),
        error.AuthenticationFailed => types.statusCode(.auth_failed),
        error.KeyExchangeFailed => types.statusCode(.invalid_signature),
        else => types.statusCode(.io_error),
    };
}

pub export fn zakanto_generate_x25519_keypair(
    out_pk32: ?[*]u8,
    out_sk32: ?[*]u8,
) c_int {
    const pk = out_pk32 orelse return types.statusCode(.invalid_arg);
    const sk = out_sk32 orelse return types.statusCode(.invalid_arg);
    const io = signals_mod.ensureIo() orelse return types.statusCode(.io_error);
    const kp = std.crypto.dh.X25519.KeyPair.generate(io);
    @memcpy(pk[0..32], &kp.public_key);
    @memcpy(sk[0..32], &kp.secret_key);
    return types.statusCode(.ok);
}

pub export fn zakanto_seal_kzsr(
    recipient_pk32: ?[*]const u8,
    plaintext: ?[*]const u8,
    plaintext_len: usize,
    out_buf: ?[*]u8,
    out_buf_len: usize,
    out_written: ?*usize,
) c_int {
    const pk = recipient_pk32 orelse return types.statusCode(.invalid_arg);
    const pt = plaintext orelse return types.statusCode(.invalid_arg);
    const out = out_buf orelse return types.statusCode(.invalid_arg);
    const written = out_written orelse return types.statusCode(.invalid_arg);
    const io = signals_mod.ensureIo() orelse return types.statusCode(.io_error);
    const pk_arr: *const [32]u8 = @ptrCast(pk);
    const n = encrypter.sealKzsr(io, pk_arr, pt[0..plaintext_len], out[0..out_buf_len]) catch |e| {
        return statusFromEncrypterError(e);
    };
    written.* = n;
    return types.statusCode(.ok);
}

pub export fn zakanto_unseal_kzsr(
    recipient_sk32: ?[*]const u8,
    sealed: ?[*]const u8,
    sealed_len: usize,
    out_plaintext: ?[*]u8,
    out_plaintext_len: usize,
    out_written: ?*usize,
) c_int {
    const sk = recipient_sk32 orelse return types.statusCode(.invalid_arg);
    const s = sealed orelse return types.statusCode(.invalid_arg);
    const out = out_plaintext orelse return types.statusCode(.invalid_arg);
    const written = out_written orelse return types.statusCode(.invalid_arg);
    const sk_arr: *const [32]u8 = @ptrCast(sk);
    const n = encrypter.unsealKzsr(sk_arr, s[0..sealed_len], out[0..out_plaintext_len]) catch |e| {
        return statusFromEncrypterError(e);
    };
    written.* = n;
    return types.statusCode(.ok);
}

pub export fn zakanto_seal_kzsp(
    passphrase: ?[*]const u8,
    passphrase_len: usize,
    plaintext: ?[*]const u8,
    plaintext_len: usize,
    out_buf: ?[*]u8,
    out_buf_len: usize,
    out_written: ?*usize,
) c_int {
    const pw = passphrase orelse return types.statusCode(.invalid_arg);
    const pt = plaintext orelse return types.statusCode(.invalid_arg);
    const out = out_buf orelse return types.statusCode(.invalid_arg);
    const written = out_written orelse return types.statusCode(.invalid_arg);
    const io = signals_mod.ensureIo() orelse return types.statusCode(.io_error);
    const alloc = std.heap.page_allocator;
    const n = encrypter.sealKzsp(io, alloc, pt[0..plaintext_len], pw[0..passphrase_len], out[0..out_buf_len]) catch |e| {
        return statusFromEncrypterError(e);
    };
    written.* = n;
    return types.statusCode(.ok);
}

pub export fn zakanto_unseal_kzsp(
    passphrase: ?[*]const u8,
    passphrase_len: usize,
    sealed: ?[*]const u8,
    sealed_len: usize,
    out_plaintext: ?[*]u8,
    out_plaintext_len: usize,
    out_written: ?*usize,
) c_int {
    const pw = passphrase orelse return types.statusCode(.invalid_arg);
    const s = sealed orelse return types.statusCode(.invalid_arg);
    const out = out_plaintext orelse return types.statusCode(.invalid_arg);
    const written = out_written orelse return types.statusCode(.invalid_arg);
    const io = signals_mod.ensureIo() orelse return types.statusCode(.io_error);
    const alloc = std.heap.page_allocator;
    const n = encrypter.unsealKzsp(io, alloc, s[0..sealed_len], pw[0..passphrase_len], out[0..out_plaintext_len]) catch |e| {
        return statusFromEncrypterError(e);
    };
    written.* = n;
    return types.statusCode(.ok);
}

test "encrypter_c_api: null pointer validation" {
    var pk: [32]u8 = undefined;
    var sk: [32]u8 = undefined;
    var buf: [256]u8 = undefined;
    var written: usize = 0;
    const pt = "hello";
    const pw = "secret";

    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_generate_x25519_keypair(null, &sk));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_generate_x25519_keypair(&pk, null));

    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_seal_kzsr(null, pt, pt.len, &buf, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_seal_kzsr(&pk, null, pt.len, &buf, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_seal_kzsr(&pk, pt, pt.len, null, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_seal_kzsr(&pk, pt, pt.len, &buf, buf.len, null));

    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_unseal_kzsr(null, &buf, buf.len, &buf, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_unseal_kzsr(&sk, null, buf.len, &buf, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_unseal_kzsr(&sk, &buf, buf.len, null, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_unseal_kzsr(&sk, &buf, buf.len, &buf, buf.len, null));

    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_seal_kzsp(null, pw.len, pt, pt.len, &buf, buf.len, &written));
    try std.testing.expectEqual(types.statusCode(.invalid_arg), zakanto_unseal_kzsp(null, pw.len, &buf, buf.len, &buf, buf.len, &written));
}

test "encrypter_c_api: KZSR roundtrip, short buffer, and tamper rejection" {
    signals_mod.setIo(std.testing.io);

    var pk: [32]u8 = undefined;
    var sk: [32]u8 = undefined;
    try std.testing.expectEqual(types.statusCode(.ok), zakanto_generate_x25519_keypair(&pk, &sk));

    const msg = "zakanto-kzsr-payload";
    var sealed: [512]u8 = undefined;
    var sealed_len: usize = 0;

    // Buffer too small
    try std.testing.expectEqual(
        types.statusCode(.buffer_too_small),
        zakanto_seal_kzsr(&pk, msg, msg.len, &sealed, 8, &sealed_len),
    );

    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_seal_kzsr(&pk, msg, msg.len, &sealed, sealed.len, &sealed_len),
    );
    try std.testing.expect(sealed_len > msg.len);

    var out: [512]u8 = undefined;
    var out_len: usize = 0;
    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_unseal_kzsr(&sk, &sealed, sealed_len, &out, out.len, &out_len),
    );
    try std.testing.expectEqualSlices(u8, msg, out[0..out_len]);

    // Tamper last byte (AEAD tag / ciphertext)
    var tampered = sealed;
    tampered[sealed_len - 1] ^= 0x01;
    try std.testing.expectEqual(
        types.statusCode(.auth_failed),
        zakanto_unseal_kzsr(&sk, &tampered, sealed_len, &out, out.len, &out_len),
    );
}

test "encrypter_c_api: KZSP roundtrip and wrong passphrase" {
    signals_mod.setIo(std.testing.io);

    const msg = "zakanto-kzsp-payload";
    const pw = "correct-horse-battery";
    const wrong_pw = "wrong-passphrase";

    var sealed: [512]u8 = undefined;
    var sealed_len: usize = 0;
    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_seal_kzsp(pw, pw.len, msg, msg.len, &sealed, sealed.len, &sealed_len),
    );

    var out: [512]u8 = undefined;
    var out_len: usize = 0;
    try std.testing.expectEqual(
        types.statusCode(.ok),
        zakanto_unseal_kzsp(pw, pw.len, &sealed, sealed_len, &out, out.len, &out_len),
    );
    try std.testing.expectEqualSlices(u8, msg, out[0..out_len]);

    try std.testing.expectEqual(
        types.statusCode(.auth_failed),
        zakanto_unseal_kzsp(wrong_pw, wrong_pw.len, &sealed, sealed_len, &out, out.len, &out_len),
    );
}
