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
//! Full C-ABI usage tour for Rust consumers (`cargo run --example api_tour`).

mod ffi {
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
use std::ffi::CString;
use std::time::{SystemTime, UNIX_EPOCH};

const ZAKANTO_OK: i32 = ZakantoStatus::ZAKANTO_OK as i32;

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn demo_signals_and_kdf(salt: &str) {
    let mut sig = ZakantoSignals::default();
    let sig_rc = unsafe {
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
    if sig_rc != ZAKANTO_OK {
        eprintln!("collect_signals failed (rc={sig_rc}); skipping KDF tour");
        return;
    }

    let mut key_a = [0u8; 32];
    let mut key_b = [0u8; 32];
    let kdf_a_rc = unsafe {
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
    let kdf_b_rc = unsafe {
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
    println!("derive_key rc: a={kdf_a_rc}, b={kdf_b_rc}");

    let match_rc = unsafe { zakanto_verify_key_ct(key_a.as_ptr(), key_b.as_ptr(), key_a.len()) };
    println!("key match status: {match_rc}");

    let feature_flag: u64 = 0x0FEDCBA987654321;
    let mut masked: u64 = 0;
    let mut unmasked: u64 = 0;
    let mask_rc = unsafe {
        zakanto_unmask_word(
            key_a.as_ptr(),
            key_a.len(),
            9,
            feature_flag,
            &mut masked,
        )
    };
    if mask_rc == ZAKANTO_OK {
        let unmask_rc = unsafe {
            zakanto_unmask_word(key_a.as_ptr(), key_a.len(), 9, masked, &mut unmasked)
        };
        println!(
            "unmask rc: {unmask_rc}, unmasked == original: {}",
            u8::from(unmasked == feature_flag)
        );
    } else {
        println!("mask word failed (rc={mask_rc})");
    }

    let sealed = unsafe { zakanto_seal_binary_once(key_a.as_ptr()) };
    if !sealed.is_null() {
        let mut word: u64 = 0;
        let rc = unsafe { zakanto_unmask_sealed_word(1, 0xAABBCCDDEEFF0011, &mut word) };
        println!("sealed word unmask rc: {rc} (val=0x{word:x})");
    } else {
        println!("seal_binary_once returned null");
    }
}

fn demo_token_and_lifecycle(
    state_dir: &str,
    pubkey: &[u8; 32],
    token: &[u8],
    salt: &str,
    now_unix: u64,
) {
    let verify_rc =
        unsafe { zakanto_verify_kzlc(token.as_ptr(), token.len(), pubkey.as_ptr(), now_unix) };
    println!("verify_kzlc rc: {verify_rc}");

    let mut license_id = [0u8; 16];
    let mut tier: u8 = 0;
    let mut max_devices: u8 = 0;
    let mut issued_unix: u64 = 0;
    let mut expires_unix: u64 = 0;
    let inspect_rc = unsafe {
        zakanto_inspect_kzlc(
            token.as_ptr(),
            token.len(),
            pubkey.as_ptr(),
            now_unix,
            license_id.as_mut_ptr(),
            &mut tier,
            &mut max_devices,
            &mut issued_unix,
            &mut expires_unix,
        )
    };
    println!("inspect_kzlc rc: {inspect_rc} (tier={tier}, max_devices={max_devices})");

    let Ok(state_dir_c) = CString::new(state_dir) else {
        eprintln!("invalid state_dir path");
        return;
    };

    let mut activated = ZakantoLicenseResult::default();
    let act_rc = unsafe {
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
    println!("activate_license rc: {act_rc}");

    let mut startup = ZakantoLicenseResult::default();
    let start_rc = unsafe {
        zakanto_verify_startup(
            state_dir_c.as_ptr(),
            pubkey.as_ptr(),
            salt.as_ptr(),
            salt.len(),
            now_unix + 10,
            &mut startup,
        )
    };
    println!("verify_startup rc: {start_rc}");

    let mut recovered = ZakantoLicenseResult::default();
    let rec_rc = unsafe {
        zakanto_recover_binding(
            state_dir_c.as_ptr(),
            pubkey.as_ptr(),
            salt.as_ptr(),
            salt.len(),
            now_unix + 20,
            &mut recovered,
        )
    };
    println!("recover_binding rc: {rec_rc}");

    let deact_rc = unsafe { zakanto_deactivate(state_dir_c.as_ptr()) };
    println!("deactivate rc: {deact_rc}");
}

#[cfg(feature = "encrypter")]
fn demo_encrypter() {
    let mut pk = [0u8; ZAKANTO_X25519_KEY_LEN];
    let mut sk = [0u8; ZAKANTO_X25519_KEY_LEN];
    let kp_rc = unsafe { zakanto_generate_x25519_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if kp_rc != ZAKANTO_OK {
        eprintln!("generate_x25519_keypair failed (rc={kp_rc})");
        return;
    }

    let msg = b"zakanto-payload";
    let kzr_cap = ZAKANTO_KZSR_HEADER_LEN + msg.len() + ZAKANTO_AEAD_TAG_LEN;
    let mut kzr_out = vec![0u8; kzr_cap];
    let mut kzr_len: usize = 0;
    let seal_sr_rc = unsafe {
        zakanto_seal_kzsr(
            pk.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            kzr_out.as_mut_ptr(),
            kzr_out.len(),
            &mut kzr_len,
        )
    };
    if seal_sr_rc == ZAKANTO_OK {
        let mut plain = vec![0u8; msg.len()];
        let mut plain_len: usize = 0;
        let unseal_sr_rc = unsafe {
            zakanto_unseal_kzsr(
                sk.as_ptr(),
                kzr_out.as_ptr(),
                kzr_len,
                plain.as_mut_ptr(),
                plain.len(),
                &mut plain_len,
            )
        };
        let matched = unseal_sr_rc == ZAKANTO_OK && plain_len == msg.len() && &plain[..plain_len] == msg;
        println!(
            "kzsr roundtrip rc: seal={seal_sr_rc}, unseal={unseal_sr_rc}, match={}",
            u8::from(matched)
        );
    } else {
        println!("kzsr seal rc: {seal_sr_rc}");
    }

    let pass = b"example-passphrase";
    let kzp_cap = ZAKANTO_KZSP_HEADER_LEN + msg.len() + ZAKANTO_AEAD_TAG_LEN;
    let mut kzp_out = vec![0u8; kzp_cap];
    let mut kzp_len: usize = 0;
    let seal_sp_rc = unsafe {
        zakanto_seal_kzsp(
            pass.as_ptr(),
            pass.len(),
            msg.as_ptr(),
            msg.len(),
            kzp_out.as_mut_ptr(),
            kzp_out.len(),
            &mut kzp_len,
        )
    };
    if seal_sp_rc == ZAKANTO_OK {
        let mut plain = vec![0u8; msg.len()];
        let mut plain_len: usize = 0;
        let unseal_sp_rc = unsafe {
            zakanto_unseal_kzsp(
                pass.as_ptr(),
                pass.len(),
                kzp_out.as_ptr(),
                kzp_len,
                plain.as_mut_ptr(),
                plain.len(),
                &mut plain_len,
            )
        };
        let matched = unseal_sp_rc == ZAKANTO_OK && plain_len == msg.len() && &plain[..plain_len] == msg;
        println!(
            "kzsp roundtrip rc: seal={seal_sp_rc}, unseal={unseal_sp_rc}, match={}",
            u8::from(matched)
        );
    } else {
        println!("kzsp seal rc: {seal_sp_rc}");
    }
}

fn main() {
    let salt = "kinetib.prod";
    let now_unix = now_unix_seconds();

    demo_signals_and_kdf(salt);

    // Placeholder zero pubkey and 8-byte token: expect rc=5 (ZAKANTO_INVALID_LICENSE)
    // on token/lifecycle calls until replaced with real .kzlc and key material.
    let pubkey = [0u8; 32];
    let sample_token = [1u8, 2, 3, 4, 5, 6, 7, 8];
    demo_token_and_lifecycle("/var/lib/zakanto/state", &pubkey, &sample_token, salt, now_unix);

    #[cfg(feature = "encrypter")]
    demo_encrypter();
}
