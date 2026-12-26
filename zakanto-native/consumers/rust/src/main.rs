// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//! Zakanto — local-first licensing, cryptographic token verification,
//! and hardware-binding SDK.
//!
//! Copyright (C) 2026 Anshu Gondi
//!
//! This file is part of Zakanto v0.3.0 and later editions (covering
//! the native Zig/C-ABI core, language consumers/wrappers, and
//! compatibility shims). It is dual-licensed under the GNU General
//! Public License v3 (GPLv3) OR the Zakanto Commercial License — see
//! `LICENSE` and `COMMERCIAL-LICENSE.md` at the repository root.
//!
//! Zakanto v0.2.1 and all earlier versions remain licensed under
//! Apache-2.0 (see the `LICENSE` file at the `v0.2.1` tag). This
//! GPLv3 license does not apply retroactively to those releases.
//!
//! This program is free software: you can redistribute it and/or modify
//! it under the terms of the GNU General Public License as published by
//! the Free Software Foundation, either version 3 of the License, or
//! (at your option) any later version.
//!
//! This program is distributed in the hope that it will be useful,
//! but WITHOUT ANY WARRANTY; without even the implied warranty of
//! MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
//! GNU General Public License for more details.
//!
//! You should have received a copy of the GNU General Public License
//! along with this program. If not, see <https://www.gnu.org/licenses/>.
//!
//! Zakanto Rust consumer — a thin FFI wrapper over `libzakanto.a`.
//!
//! Mirrors `consumers/cpp23/main.cpp` — the same `--compare`, the same
//! positive-path lifecycle, the same encrypter smoke test, the same
//! `--bench`. The C ABI is the stable boundary; this crate is a Rust
//! consumer, not a re-implementation of the license logic.

mod bench;

pub mod ffi {
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    #![allow(unused_imports)]

    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

    #[cfg(feature = "encrypter")]
    pub const ZAKANTO_KZSP_HEADER_LEN: usize = 45;
    #[cfg(feature = "encrypter")]
    pub const ZAKANTO_KZSR_HEADER_LEN: usize = 61;
    #[cfg(feature = "encrypter")]
    pub const ZAKANTO_AEAD_TAG_LEN: usize = 16;
    #[cfg(feature = "encrypter")]
    pub const ZAKANTO_X25519_KEY_LEN: usize = 32;
}

use ffi::*;
use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

const ZAKANTO_OK: i32 = ZakantoStatus::ZAKANTO_OK as i32;
const ZAKANTO_IO_ERROR: i32 = ZakantoStatus::ZAKANTO_IO_ERROR as i32;
const ZAKANTO_MISMATCH: i32 = ZakantoStatus::ZAKANTO_MISMATCH as i32;
const ZAKANTO_INVALID_LICENSE: i32 = ZakantoStatus::ZAKANTO_INVALID_LICENSE as i32;
#[cfg(feature = "encrypter")]
const ZAKANTO_AUTH_FAILED: i32 = ZakantoStatus::ZAKANTO_AUTH_FAILED as i32;

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn check_status(label: &str, got: i32, expected: i32) -> bool {
    if got != expected {
        eprintln!("[FAIL] {label}: expected status {expected}, got {got}");
        return false;
    }
    true
}

fn read_file_bytes(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok().filter(|v| !v.is_empty())
}

fn run_compare_mode(left: &Path, right: &Path) -> i32 {
    let Some(left_bytes) = read_file_bytes(left) else {
        eprintln!("[FAIL] could not open fixture file: {}", left.display());
        return 1;
    };
    let Some(right_bytes) = read_file_bytes(right) else {
        eprintln!("[FAIL] could not open fixture file: {}", right.display());
        return 1;
    };
    if left_bytes == right_bytes {
        println!("[OK] BYTE-IDENTICAL ({} bytes)", left_bytes.len());
        0
    } else {
        eprintln!(
            "[FAIL] DIFF (left={} bytes, right={} bytes)",
            left_bytes.len(),
            right_bytes.len()
        );
        1
    }
}

fn run_positive_lifecycle_test(
    token_path: &Path,
    pubkey_path: &Path,
    now_unix: u64,
    salt: &str,
) -> bool {
    let Some(token) = read_file_bytes(token_path) else {
        eprintln!("[FAIL] could not open token: {}", token_path.display());
        return false;
    };
    let Some(pubkey) = read_file_bytes(pubkey_path) else {
        eprintln!("[FAIL] could not open pubkey: {}", pubkey_path.display());
        return false;
    };
    if pubkey.len() != 32 {
        eprintln!("[FAIL] public key must be 32 bytes, got {}", pubkey.len());
        return false;
    }

    // 1. verify_kzlc
    let rc = unsafe { zakanto_verify_kzlc(token.as_ptr(), token.len(), pubkey.as_ptr(), now_unix) };
    if !check_status("zakanto_verify_kzlc(fixture)", rc, ZAKANTO_OK) {
        return false;
    }

    // 2. inspect_kzlc
    let mut inspected_id = [0u8; 16];
    let mut inspected_tier: u8 = 0;
    let mut inspected_max_devices: u8 = 0;
    let mut inspected_issued: u64 = 0;
    let mut inspected_expires: u64 = 0;
    let rc = unsafe {
        zakanto_inspect_kzlc(
            token.as_ptr(),
            token.len(),
            pubkey.as_ptr(),
            now_unix,
            inspected_id.as_mut_ptr(),
            &mut inspected_tier,
            &mut inspected_max_devices,
            &mut inspected_issued,
            &mut inspected_expires,
        )
    };
    if !check_status("zakanto_inspect_kzlc(fixture)", rc, ZAKANTO_OK) {
        return false;
    }

    // 3. The temp state dir — mirrors the C++ consumer.
    let state_dir = env::temp_dir().join("zakanto_rust_lifecycle_smoke");
    let _ = fs::remove_dir_all(&state_dir);
    let _ = fs::create_dir_all(&state_dir);
    let state_dir_c = match std::ffi::CString::new(state_dir.to_str().unwrap()) {
        Ok(c) => c,
        Err(_) => return false,
    };

    // 4. activate_license
    let mut activated = ZakantoLicenseResult::default();
    let rc = unsafe {
        zakanto_activate_license(
            state_dir_c.as_ptr(),
            token.as_ptr(),
            token.len(),
            pubkey.as_ptr(),
            salt.as_ptr(),
            salt.len(),
            now_unix,
            &mut activated,
        )
    };
    if !check_status("zakanto_activate_license", rc, ZAKANTO_OK) {
        let _ = fs::remove_dir_all(&state_dir);
        return false;
    }

    // 5. verify_startup
    let mut startup = ZakantoLicenseResult::default();
    let rc = unsafe {
        zakanto_verify_startup(
            state_dir_c.as_ptr(),
            pubkey.as_ptr(),
            salt.as_ptr(),
            salt.len(),
            now_unix + 10,
            &mut startup,
        )
    };
    if !check_status("zakanto_verify_startup", rc, ZAKANTO_OK) {
        let _ = fs::remove_dir_all(&state_dir);
        return false;
    }

    // 6. Field parity
    if activated.license_id != startup.license_id
        || activated.key != startup.key
        || activated.tier != startup.tier
        || activated.max_devices != startup.max_devices
        || inspected_id != activated.license_id
        || inspected_tier != activated.tier
        || inspected_max_devices != activated.max_devices
        || inspected_issued != activated.issued_unix
        || inspected_expires != activated.expires_unix
    {
        eprintln!("[FAIL] inspect/activate/startup license fields do not match");
        let _ = fs::remove_dir_all(&state_dir);
        return false;
    }

    // 7. recover_binding
    let mut recovered = ZakantoLicenseResult::default();
    let rc = unsafe {
        zakanto_recover_binding(
            state_dir_c.as_ptr(),
            pubkey.as_ptr(),
            salt.as_ptr(),
            salt.len(),
            now_unix + 20,
            &mut recovered,
        )
    };
    if !check_status("zakanto_recover_binding", rc, ZAKANTO_OK) {
        let _ = fs::remove_dir_all(&state_dir);
        return false;
    }

    // 8. deactivate
    let rc = unsafe { zakanto_deactivate(state_dir_c.as_ptr()) };
    let _ = fs::remove_dir_all(&state_dir);
    if !check_status("zakanto_deactivate(fixture)", rc, ZAKANTO_OK) {
        return false;
    }

    println!(
        "[OK] positive-path license lifecycle passed (tier={}, max_devices={}, expires={})",
        startup.tier, startup.max_devices, startup.expires_unix
    );
    true
}

#[cfg(feature = "encrypter")]
fn run_encrypter_smoke_test() -> bool {
    // KZSR roundtrip + tamper
    let mut pk = [0u8; ZAKANTO_X25519_KEY_LEN];
    let mut sk = [0u8; ZAKANTO_X25519_KEY_LEN];
    let rc = unsafe { zakanto_generate_x25519_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if !check_status("zakanto_generate_x25519_keypair", rc, ZAKANTO_OK) {
        return false;
    }

    let plaintext = b"hello kinetib kzsr";
    let cap = ZAKANTO_KZSR_HEADER_LEN + plaintext.len() + ZAKANTO_AEAD_TAG_LEN;
    let mut sealed = vec![0u8; cap];
    let mut sealed_len: usize = 0;
    let rc = unsafe {
        zakanto_seal_kzsr(
            pk.as_ptr(),
            plaintext.as_ptr(),
            plaintext.len(),
            sealed.as_mut_ptr(),
            sealed.len(),
            &mut sealed_len,
        )
    };
    if !check_status("zakanto_seal_kzsr", rc, ZAKANTO_OK) {
        return false;
    }
    if sealed_len != cap {
        eprintln!("[FAIL] KZSR sealed length: expected {cap}, got {sealed_len}");
        return false;
    }

    let mut opened = vec![0u8; plaintext.len()];
    let mut opened_len: usize = 0;
    let rc = unsafe {
        zakanto_unseal_kzsr(
            sk.as_ptr(),
            sealed.as_ptr(),
            sealed.len(),
            opened.as_mut_ptr(),
            opened.len(),
            &mut opened_len,
        )
    };
    if !check_status("zakanto_unseal_kzsr", rc, ZAKANTO_OK) {
        return false;
    }
    if opened_len != plaintext.len() || &opened[..opened_len] != plaintext.as_slice() {
        eprintln!("[FAIL] KZSR roundtrip plaintext mismatch");
        return false;
    }

    // Tamper — flip a byte in the ephemeral_pk region.
    sealed[10] ^= 0x01;
    let rc = unsafe {
        zakanto_unseal_kzsr(
            sk.as_ptr(),
            sealed.as_ptr(),
            sealed.len(),
            opened.as_mut_ptr(),
            opened.len(),
            &mut opened_len,
        )
    };
    if !check_status("zakanto_unseal_kzsr(tamper)", rc, ZAKANTO_AUTH_FAILED) {
        return false;
    }

    // KZSP roundtrip + tamper + wrong passphrase
    let pass = b"correct horse battery staple";
    let cap = ZAKANTO_KZSP_HEADER_LEN + plaintext.len() + ZAKANTO_AEAD_TAG_LEN;
    let mut sealed = vec![0u8; cap];
    let mut sealed_len: usize = 0;
    let rc = unsafe {
        zakanto_seal_kzsp(
            pass.as_ptr(),
            pass.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            sealed.as_mut_ptr(),
            sealed.len(),
            &mut sealed_len,
        )
    };
    if !check_status("zakanto_seal_kzsp", rc, ZAKANTO_OK) {
        return false;
    }
    if sealed_len != cap {
        eprintln!("[FAIL] KZSP sealed length: expected {cap}, got {sealed_len}");
        return false;
    }

    let mut opened = vec![0u8; plaintext.len()];
    let mut opened_len: usize = 0;
    let rc = unsafe {
        zakanto_unseal_kzsp(
            pass.as_ptr(),
            pass.len(),
            sealed.as_ptr(),
            sealed.len(),
            opened.as_mut_ptr(),
            opened.len(),
            &mut opened_len,
        )
    };
    if !check_status("zakanto_unseal_kzsp", rc, ZAKANTO_OK) {
        return false;
    }
    if opened_len != plaintext.len() || &opened[..opened_len] != plaintext.as_slice() {
        eprintln!("[FAIL] KZSP roundtrip plaintext mismatch");
        return false;
    }

    sealed[10] ^= 0x01;
    let rc = unsafe {
        zakanto_unseal_kzsp(
            pass.as_ptr(),
            pass.len(),
            sealed.as_ptr(),
            sealed.len(),
            opened.as_mut_ptr(),
            opened.len(),
            &mut opened_len,
        )
    };
    if !check_status("zakanto_unseal_kzsp(tamper)", rc, ZAKANTO_AUTH_FAILED) {
        return false;
    }

    let wrong = b"wrong passphrase";
    let rc = unsafe {
        zakanto_unseal_kzsp(
            wrong.as_ptr(),
            wrong.len(),
            sealed.as_ptr(),
            sealed.len(),
            opened.as_mut_ptr(),
            opened.len(),
            &mut opened_len,
        )
    };
    if !check_status(
        "zakanto_unseal_kzsp(wrong passphrase)",
        rc,
        ZAKANTO_AUTH_FAILED,
    ) {
        return false;
    }

    println!("[OK] encrypter KZSR + KZSP roundtrip + tamper-reject passed");
    true
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    // --compare
    if args.len() >= 2 && args[0] == "--compare" {
        process::exit(run_compare_mode(Path::new(&args[1]), Path::new(&args[2])));
    }

    // --bench
    if args.len() >= 3 && args[0] == "--bench" {
        let Some(token) = read_file_bytes(Path::new(&args[1])) else {
            eprintln!("[FAIL] could not open token: {}", args[1]);
            process::exit(1);
        };
        let Some(pubkey) = read_file_bytes(Path::new(&args[2])) else {
            eprintln!("[FAIL] could not open pubkey: {}", args[2]);
            process::exit(1);
        };
        bench::run_ffi_benchmarks(&token, &pubkey);
        process::exit(0);
    }

    // 1. Legacy v0.2.0 signals + derive + verify + unmask
    let mut sig = ZakantoSignals::default();
    let rc = unsafe {
        zakanto_collect_signals(
            1700000000,
            1750000000,
            0x1122334455667788,
            90,
            1,
            0x4242,
            &mut sig,
        )
    };
    if !check_status("zakanto_collect_signals", rc, ZAKANTO_OK) {
        process::exit(1);
    }

    let salt = "kinetib.prod";
    let mut key_a = [0u8; 32];
    let mut key_b = [0u8; 32];

    let rc = unsafe {
        zakanto_derive_key(
            &sig,
            salt.as_ptr(),
            salt.len(),
            std::ptr::null(),
            0,
            key_a.as_mut_ptr(),
            key_a.len(),
        )
    };
    if !check_status("zakanto_derive_key(a)", rc, ZAKANTO_OK) {
        process::exit(1);
    }
    let rc = unsafe {
        zakanto_derive_key(
            &sig,
            salt.as_ptr(),
            salt.len(),
            std::ptr::null(),
            0,
            key_b.as_mut_ptr(),
            key_b.len(),
        )
    };
    if !check_status("zakanto_derive_key(b)", rc, ZAKANTO_OK) {
        process::exit(1);
    }

    let rc = unsafe { zakanto_verify_key_ct(key_a.as_ptr(), key_b.as_ptr(), 32) };
    if !check_status("zakanto_verify_key_ct(match)", rc, ZAKANTO_OK) {
        process::exit(1);
    }

    key_b[15] ^= 0x01;
    let rc = unsafe { zakanto_verify_key_ct(key_a.as_ptr(), key_b.as_ptr(), 32) };
    if !check_status("zakanto_verify_key_ct(mismatch)", rc, ZAKANTO_MISMATCH) {
        process::exit(1);
    }

    let secret: u64 = 0x0FEDCBA987654321;
    let mut masked: u64 = 0;
    let mut restored: u64 = 0;
    let rc = unsafe { zakanto_unmask_word(key_a.as_ptr(), 32, 9, secret, &mut masked) };
    if !check_status("mask", rc, ZAKANTO_OK) {
        process::exit(1);
    }
    let rc = unsafe { zakanto_unmask_word(key_a.as_ptr(), 32, 9, masked, &mut restored) };
    if !check_status("unmask", rc, ZAKANTO_OK) {
        process::exit(1);
    }
    if masked == secret || restored != secret {
        eprintln!("[FAIL] word mask round-trip failed");
        process::exit(1);
    }

    // 2. v0.3.0 token/seal ABI symbol + negative-path checks
    let dummy_pk = [0x5Au8; 32];
    let short_token = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let host_now = current_unix_seconds();
    let rc = unsafe {
        zakanto_verify_kzlc(
            short_token.as_ptr(),
            short_token.len(),
            dummy_pk.as_ptr(),
            if host_now > 0 { host_now } else { 1750000000 },
        )
    };
    if !check_status("zakanto_verify_kzlc(short)", rc, ZAKANTO_INVALID_LICENSE) {
        process::exit(1);
    }

    let sealed = unsafe { zakanto_seal_binary_once(key_a.as_ptr()) };
    if sealed.is_null() {
        eprintln!("[FAIL] zakanto_seal_binary_once returned null");
        process::exit(1);
    }

    let mut sealed_out: u64 = 0;
    let rc = unsafe { zakanto_unmask_sealed_word(1, 0xAABBCCDDEEFF0011, &mut sealed_out) };
    if rc != ZAKANTO_OK && rc != ZAKANTO_MISMATCH {
        eprintln!("[FAIL] zakanto_unmask_sealed_word unexpected rc={rc}");
        process::exit(1);
    }

    // 2b. Encrypter smoke test (gated on the `encrypter` feature)
    #[cfg(feature = "encrypter")]
    {
        if !run_encrypter_smoke_test() {
            process::exit(1);
        }
    }
    #[cfg(not(feature = "encrypter"))]
    {
        println!("[SKIP] encrypter smoke test (build with --features encrypter)");
    }

    // 3. Positive-path lifecycle (if fixture args provided)
    if args.len() >= 2 {
        let mut now_unix = if host_now > 0 { host_now } else { 1750000000 };
        if args.len() >= 3 {
            now_unix = args[2].parse().unwrap_or(now_unix);
        }
        if !run_positive_lifecycle_test(Path::new(&args[0]), Path::new(&args[1]), now_unix, salt) {
            process::exit(1);
        }
    } else {
        println!("[SKIP] positive-path lifecycle test (pass <token.kzlc> <pubkey.bin> [now_unix])");
    }

    // 4. Lifecycle cleanup check
    let state_dir = env::temp_dir().join("zakanto_rust_smoke");
    let _ = fs::create_dir_all(&state_dir);
    let state_dir_c = std::ffi::CString::new(state_dir.to_str().unwrap()).unwrap();
    let rc = unsafe { zakanto_deactivate(state_dir_c.as_ptr()) };
    let _ = fs::remove_dir_all(&state_dir);
    if rc != ZAKANTO_OK && rc != ZAKANTO_IO_ERROR {
        eprintln!("[FAIL] zakanto_deactivate unexpected rc={rc}");
        process::exit(1);
    }

    println!("[OK] zakanto_rust_consumer ABI smoke checks passed");
}

#[cfg(test)]
mod memory_checks {
    use super::*;
    use std::ffi::CString;
    use std::mem::{align_of, size_of};

    #[test]
    fn miri_ffi_types_and_status_codes() {
        assert!(size_of::<ZakantoSignals>() > 0);
        assert!(size_of::<ZakantoLicenseResult>() > 0);
        assert_eq!(align_of::<[u8; 32]>(), 1);
        assert_ne!(ZAKANTO_OK, ZAKANTO_INVALID_LICENSE);
        assert_ne!(ZAKANTO_MISMATCH, ZAKANTO_IO_ERROR);

        let res = ZakantoLicenseResult::default();
        assert_eq!(res.tier, 0);
        assert_eq!(res.max_devices, 0);
    }

    #[test]
    fn miri_cstring_and_slice_provenance() {
        let dir = CString::new("/tmp/zakanto_miri_state").expect("no interior NUL");
        let ptr = dir.as_ptr();
        assert!(!ptr.is_null());

        let salt = "kinetib.prod";
        let key_buf = [0u8; 32];
        let token_buf = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(salt.as_ptr().align_offset(1), 0);
        assert_eq!(key_buf.len(), 32);
        assert_eq!(token_buf.len(), 8);
        drop(dir);
    }

    #[test]
    #[cfg(not(miri))]
    fn native_ffi_signals_and_kdf_roundtrip() {
        let mut sig = ZakantoSignals::default();
        let rc = unsafe {
            zakanto_collect_signals(
                1700000000,
                1750000000,
                0x1122334455667788,
                90,
                1,
                0x4242,
                &mut sig,
            )
        };
        assert_eq!(rc, ZAKANTO_OK);

        let salt = "kinetib.prod";
        let mut key_a = [0u8; 32];
        let mut key_b = [0u8; 32];
        let rc_a = unsafe {
            zakanto_derive_key(
                &sig,
                salt.as_ptr(),
                salt.len(),
                std::ptr::null(),
                0,
                key_a.as_mut_ptr(),
                key_a.len(),
            )
        };
        let rc_b = unsafe {
            zakanto_derive_key(
                &sig,
                salt.as_ptr(),
                salt.len(),
                std::ptr::null(),
                0,
                key_b.as_mut_ptr(),
                key_b.len(),
            )
        };
        assert_eq!(rc_a, ZAKANTO_OK);
        assert_eq!(rc_b, ZAKANTO_OK);

        let match_rc = unsafe { zakanto_verify_key_ct(key_a.as_ptr(), key_b.as_ptr(), 32) };
        assert_eq!(match_rc, ZAKANTO_OK);
    }
}
