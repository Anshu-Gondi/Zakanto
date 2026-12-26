// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
// Zakanto — local-first licensing, cryptographic token verification,
// and hardware-binding SDK.
//
// Copyright (C) 2026 Anshu Gondi
//
// This file is part of Zakanto v0.3.0 and later editions (covering
// the native Zig/C-ABI core, language consumers/wrappers, and
// compatibility shims). It is dual-licensed under the GNU General
// Public License v3 (GPLv3) OR the Zakanto Commercial License — see
// LICENSE and COMMERCIAL-LICENSE.md at the repository root.
//
// Zakanto v0.2.1 and all earlier versions remain licensed under
// Apache-2.0 (see the LICENSE file at the v0.2.1 tag). This GPLv3
// license does not apply retroactively to those releases.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! FFI end-to-end latency bench — mirrors `consumers/cpp23/bench.cpp`.

use std::time::Instant;

use super::ffi::*;

const CAP: usize = 100_000;

struct LatencySamples {
    ns: Vec<u64>,
}

impl LatencySamples {
    fn new(cap: usize) -> Self {
        Self {
            ns: Vec::with_capacity(cap),
        }
    }

    fn record(&mut self, elapsed_ns: u64) {
        if self.ns.len() < CAP {
            self.ns.push(elapsed_ns);
        }
    }

    fn finalize(&mut self) {
        self.ns.sort_unstable();
    }

    fn percentile(&self, p: f64) -> u64 {
        if self.ns.is_empty() {
            return 0;
        }
        let idx = ((self.ns.len() - 1) as f64 * p / 100.0) as usize;
        let idx = idx.min(self.ns.len() - 1);
        self.ns[idx]
    }

    fn report(&self, label: &str) {
        if self.ns.is_empty() {
            return;
        }
        let p50 = self.percentile(50.0);
        let p90 = self.percentile(90.0);
        let p99 = self.percentile(99.0);
        let p999 = self.percentile(99.9);
        let max = *self.ns.last().unwrap();
        println!(
            "  {label:<32} n={:>7}  p50={:>9} ns  p90={:>9} ns  p99={:>9} ns  p99.9={:>9} ns  max={:>9} ns",
            self.ns.len(),
            p50,
            p90,
            p99,
            p999,
            max
        );
    }
}

fn run_op<F: FnMut()>(samples: &mut LatencySamples, iters: usize, mut f: F) {
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        let elapsed = t0.elapsed().as_nanos() as u64;
        samples.record(elapsed);
    }
    samples.finalize();
}

fn run_op_batch<F: FnMut()>(iters: usize, mut f: F) -> f64 {
    let t0 = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed_ns = t0.elapsed().as_nanos() as f64;
    elapsed_ns / iters as f64
}

pub fn run_ffi_benchmarks(token: &[u8], pubkey: &[u8]) {
    let now_real = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Setup: signals + derived key.
    let mut sig = ZakantoSignals::default();
    unsafe {
        zakanto_collect_signals(
            1700000000,
            1750000000,
            0x1122334455667788,
            90,
            1,
            0x4242,
            &mut sig,
        );
    }
    let salt = "kinetib.prod";
    let mut key_a = [0u8; 32];
    let mut key_b = [0u8; 32];
    unsafe {
        zakanto_derive_key(
            &sig,
            salt.as_ptr(),
            salt.len(),
            std::ptr::null(),
            0,
            key_a.as_mut_ptr(),
            key_a.len(),
        );
    }
    key_b.copy_from_slice(&key_a);

    // 1. derive_key — 100,000
    {
        let mut s = LatencySamples::new(CAP);
        run_op(&mut s, 100_000, || unsafe {
            zakanto_derive_key(
                &sig,
                salt.as_ptr(),
                salt.len(),
                std::ptr::null(),
                0,
                key_a.as_mut_ptr(),
                key_a.len(),
            );
        });
        s.report("zakanto_derive_key");
    }

    // 2. verify_key_ct — 1,000,000 (throughput, not per-op — the clock read
    //    dominates the sub-ns op)
    {
        let ns_per_op = run_op_batch(1_000_000, || unsafe {
            zakanto_verify_key_ct(key_a.as_ptr(), key_b.as_ptr(), 32);
        });
        println!(
            "  {:<32} throughput = {:.3} ns/op",
            "zakanto_verify_key_ct", ns_per_op
        );
    }

    // 3. unmask_word — 100,000
    {
        let mut s = LatencySamples::new(CAP);
        let mut out: u64 = 0;
        run_op(&mut s, 100_000, || unsafe {
            zakanto_unmask_word(key_a.as_ptr(), 32, 9, 0x0FEDCBA987654321, &mut out);
        });
        s.report("zakanto_unmask_word");
    }

    // 4/5. verify_kzlc — valid + bad-magic (needs the fixture)
    if !token.is_empty() && pubkey.len() == 32 {
        let mut s = LatencySamples::new(1000);
        run_op(&mut s, 1000, || unsafe {
            zakanto_verify_kzlc(token.as_ptr(), token.len(), pubkey.as_ptr(), now_real);
        });
        s.report("zakanto_verify_kzlc(valid)");

        let mut bad = token.to_vec();
        bad[0] = b'X';
        let mut s = LatencySamples::new(CAP);
        run_op(&mut s, 100_000, || unsafe {
            zakanto_verify_kzlc(bad.as_ptr(), bad.len(), pubkey.as_ptr(), now_real);
        });
        s.report("zakanto_verify_kzlc(bad-magic)");
    } else {
        println!("  [skip] zakanto_verify_kzlc — pass <token.kzlc> <pubkey.bin>");
    }

    // 6. seal_binary_once (first + repeat)
    {
        let mut s = LatencySamples::new(1);
        run_op(&mut s, 1, || unsafe {
            zakanto_seal_binary_once(key_a.as_ptr());
        });
        s.report("zakanto_seal_binary_once(first)");
    }
    {
        let mut s = LatencySamples::new(CAP);
        run_op(&mut s, 100_000, || unsafe {
            zakanto_seal_binary_once(key_a.as_ptr());
        });
        s.report("zakanto_seal_binary_once(repeat)");
    }

    // 7. unmask_sealed_word — 100,000
    {
        let mut s = LatencySamples::new(CAP);
        let mut out: u64 = 0;
        run_op(&mut s, 100_000, || unsafe {
            zakanto_unmask_sealed_word(1, 0xAABBCCDDEEFF0011, &mut out);
        });
        s.report("zakanto_unmask_sealed_word");
    }

    #[cfg(feature = "encrypter")]
    {
        // 8. KZSR roundtrip — 1,000
        {
            let mut pk = [0u8; ZAKANTO_X25519_KEY_LEN];
            let mut sk = [0u8; ZAKANTO_X25519_KEY_LEN];
            unsafe {
                zakanto_generate_x25519_keypair(pk.as_mut_ptr(), sk.as_mut_ptr());
            }

            let pt = b"bench plaintext";
            let cap = ZAKANTO_KZSR_HEADER_LEN + pt.len() + ZAKANTO_AEAD_TAG_LEN;
            let mut sealed = vec![0u8; cap];
            let mut opened = vec![0u8; pt.len()];
            let mut sealed_len: usize = 0;
            let mut opened_len: usize = 0;

            let mut s = LatencySamples::new(1000);
            run_op(&mut s, 1000, || unsafe {
                zakanto_seal_kzsr(
                    pk.as_ptr(),
                    pt.as_ptr(),
                    pt.len(),
                    sealed.as_mut_ptr(),
                    sealed.len(),
                    &mut sealed_len,
                );
            });
            s.report("zakanto_seal_kzsr");

            unsafe {
                zakanto_seal_kzsr(
                    pk.as_ptr(),
                    pt.as_ptr(),
                    pt.len(),
                    sealed.as_mut_ptr(),
                    sealed.len(),
                    &mut sealed_len,
                );
            }

            let mut s = LatencySamples::new(1000);
            run_op(&mut s, 1000, || unsafe {
                zakanto_unseal_kzsr(
                    sk.as_ptr(),
                    sealed.as_ptr(),
                    sealed.len(),
                    opened.as_mut_ptr(),
                    opened.len(),
                    &mut opened_len,
                );
            });
            s.report("zakanto_unseal_kzsr");
        }

        // 9. KZSP roundtrip — 5 (Argon2id ~50–200 ms)
        {
            let pass = b"bench passphrase";
            let pt = b"bench plaintext";
            let cap = ZAKANTO_KZSP_HEADER_LEN + pt.len() + ZAKANTO_AEAD_TAG_LEN;
            let mut sealed = vec![0u8; cap];
            let mut opened = vec![0u8; pt.len()];
            let mut sealed_len: usize = 0;
            let mut opened_len: usize = 0;

            let mut s = LatencySamples::new(5);
            run_op(&mut s, 5, || unsafe {
                zakanto_seal_kzsp(
                    pass.as_ptr(),
                    pass.len(),
                    pt.as_ptr(),
                    pt.len(),
                    sealed.as_mut_ptr(),
                    sealed.len(),
                    &mut sealed_len,
                );
            });
            s.report("zakanto_seal_kzsp");

            let mut s = LatencySamples::new(5);
            run_op(&mut s, 5, || unsafe {
                zakanto_unseal_kzsp(
                    pass.as_ptr(),
                    pass.len(),
                    sealed.as_ptr(),
                    sealed.len(),
                    opened.as_mut_ptr(),
                    opened.len(),
                    &mut opened_len,
                );
            });
            s.report("zakanto_unseal_kzsp");
        }
    }
}
