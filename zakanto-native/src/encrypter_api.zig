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
