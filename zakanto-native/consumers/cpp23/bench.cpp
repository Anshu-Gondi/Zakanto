// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//
// Zakanto — local-first licensing, cryptographic token verification,
// and hardware-binding SDK.
//
// Copyright (C) 2026 Anshu Gondi
//
// This file is part of Zakanto v0.3.0 and later editions (the
// `zakanto-native/` directory). It is dual-licensed under the GNU
// General Public License v3 (GPLv3) OR the Zakanto Commercial
// License — see LICENSE and COMMERCIAL-LICENSE.md at the repository
// root.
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

#include "bench.hpp"
#include "zakanto.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// ---- Latency histogram — no heap in the hot loop ----
// The samples are recorded in a fixed array; the percentile is computed
// after the loop (sort once). The clock read per op is the only overhead.
namespace bench {

using Clock = std::chrono::steady_clock;

uint64_t current_unix_seconds() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto secs =
      std::chrono::duration_cast<std::chrono::seconds>(now).count();
  return secs > 0 ? static_cast<uint64_t>(secs) : 0ULL;
}

template <size_t N> struct LatencySamples {
  std::array<uint64_t, N> ns{};
  size_t count = 0;

  void record(uint64_t elapsed_ns) {
    if (count < N) {
      ns[count++] = elapsed_ns;
    }
  }

  // p in [0, 100] — nearest-rank percentile. p99.9 → p = 99.9
  uint64_t percentile(double p) const {
    if (count == 0)
      return 0;
    size_t idx =
        static_cast<size_t>((static_cast<double>(count - 1) * p) / 100.0);
    if (idx >= count)
      idx = count - 1;
    return ns[idx];
  }

  void finalize() {
    std::sort(ns.begin(), ns.begin() + static_cast<std::ptrdiff_t>(count));
  }

  void report(const char *label) const {
    if (count == 0)
      return;
    const uint64_t p50 = percentile(50.0);
    const uint64_t p90 = percentile(90.0);
    const uint64_t p99 = percentile(99.0);
    const uint64_t p999 = percentile(99.9);
    const uint64_t max = ns[count - 1];
    std::printf("  %-32s n=%7zu  p50=%9llu ns  p90=%9llu ns  p99=%9llu ns  "
                "p99.9=%9llu ns  max=%9llu ns\n",
                label, count, static_cast<unsigned long long>(p50),
                static_cast<unsigned long long>(p90),
                static_cast<unsigned long long>(p99),
                static_cast<unsigned long long>(p999),
                static_cast<unsigned long long>(max));
  }
};

// Run a lambda `iters` times, recording the per-op latency into `samples`.
// The caller calls `samples.report("<label>")` after this returns.
template <size_t N, typename Fn>
void run_op(LatencySamples<N> &samples, size_t iters, Fn &&fn) {
  for (size_t i = 0; i < iters; ++i) {
    const auto t0 = Clock::now();
    fn();
    const auto t1 = Clock::now();
    const uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    samples.record(ns);
  }
  samples.finalize();
}

void run_ffi_benchmarks(const std::vector<uint8_t> &token,
                        const std::vector<uint8_t> &pubkey) {
  const uint64_t now_real = current_unix_seconds();

  // ---- Setup: derived key + signals ----
  ZakantoSignals sig{};
  zakanto_collect_signals(1700000000ULL, 1750000000ULL, 0x1122334455667788ULL,
                          90, 1U, 0x4242ULL, &sig);

  const std::string salt = "kinetib.prod";
  std::array<uint8_t, 32> key_a{};
  zakanto_derive_key(&sig, reinterpret_cast<const uint8_t *>(salt.data()),
                     salt.size(), nullptr, 0, key_a.data(), key_a.size());
  std::array<uint8_t, 32> key_b = key_a;

  // ---- 1. derive_key — 100,000 iterations ----
  {
    LatencySamples<100000> s;
    run_op(s, 100000, [&] {
      zakanto_derive_key(&sig, reinterpret_cast<const uint8_t *>(salt.data()),
                         salt.size(), nullptr, 0, key_a.data(), key_a.size());
    });
    s.report("zakanto_derive_key");
  }

  // ---- 2. verify_key_ct — 1,000,000 iterations ----
  {
    LatencySamples<1000000> s;
    run_op(s, 1000000,
           [&] { zakanto_verify_key_ct(key_a.data(), key_b.data(), 32); });
    s.report("zakanto_verify_key_ct");
  }

  // ---- 3. unmask_word — 100,000 iterations ----
  {
    LatencySamples<100000> s;
    uint64_t out = 0;
    run_op(s, 100000, [&] {
      zakanto_unmask_word(key_a.data(), 32, 9ULL, 0x0FEDCBA987654321ULL, &out);
    });
    s.report("zakanto_unmask_word");
  }

  // ---- 4/5. verify_kzlc (valid + bad-magic) — needs a fixture token ----
  if (!token.empty() && pubkey.size() == 32) {
    LatencySamples<1000> s_valid;
    run_op(s_valid, 1000, [&] {
      zakanto_verify_kzlc(token.data(), token.size(), pubkey.data(), now_real);
    });
    s_valid.report("zakanto_verify_kzlc(valid)");

    std::vector<uint8_t> bad = token;
    bad[0] = 'X';
    LatencySamples<100000> s_bad;
    run_op(s_bad, 100000, [&] {
      zakanto_verify_kzlc(bad.data(), bad.size(), pubkey.data(), now_real);
    });
    s_bad.report("zakanto_verify_kzlc(bad-magic)");
  } else {
    std::printf(
        "  [skip] zakanto_verify_kzlc — pass <token.kzlc> <pubkey.bin>\n");
  }

  // ---- 6. seal_binary_once (first + repeat) ----
  {
    LatencySamples<1> s;
    run_op(s, 1, [&] { zakanto_seal_binary_once(key_a.data()); });
    s.report("zakanto_seal_binary_once(first)");
  }
  {
    LatencySamples<100000> s;
    run_op(s, 100000, [&] { zakanto_seal_binary_once(key_a.data()); });
    s.report("zakanto_seal_binary_once(repeat)");
  }

  // ---- 7. unmask_sealed_word — 100,000 iterations ----
  {
    LatencySamples<100000> s;
    run_op(s, 100000, [&] {
      uint64_t o = 0;
      zakanto_unmask_sealed_word(1ULL, 0xAABBCCDDEEFF0011ULL, &o);
    });
    s.report("zakanto_unmask_sealed_word");
  }

#ifdef ZAKANTO_HAS_ENCRYPTER
  // ---- 8. KZSR roundtrip — 1,000 iterations ----
  {
    std::array<uint8_t, ZAKANTO_X25519_KEY_LEN> pk{};
    std::array<uint8_t, ZAKANTO_X25519_KEY_LEN> sk{};
    zakanto_generate_x25519_keypair(pk.data(), sk.data());

    const std::string pt = "bench plaintext";
    const size_t cap =
        ZAKANTO_KZSR_HEADER_LEN + pt.size() + ZAKANTO_AEAD_TAG_LEN;
    std::vector<uint8_t> sealed_buf(cap);
    std::vector<uint8_t> opened(pt.size());
    size_t sealed_len = 0, opened_len = 0;

    LatencySamples<1000> s_seal;
    run_op(s_seal, 1000, [&] {
      zakanto_seal_kzsr(pk.data(), reinterpret_cast<const uint8_t *>(pt.data()),
                        pt.size(), sealed_buf.data(), sealed_buf.size(),
                        &sealed_len);
    });
    s_seal.report("zakanto_seal_kzsr");

    // seal once for the unseal bench
    zakanto_seal_kzsr(pk.data(), reinterpret_cast<const uint8_t *>(pt.data()),
                      pt.size(), sealed_buf.data(), sealed_buf.size(),
                      &sealed_len);

    LatencySamples<1000> s_unseal;
    run_op(s_unseal, 1000, [&] {
      zakanto_unseal_kzsr(sk.data(), sealed_buf.data(), sealed_buf.size(),
                          opened.data(), opened.size(), &opened_len);
    });
    s_unseal.report("zakanto_unseal_kzsr");
  }

  // ---- 9. KZSP roundtrip — 5 iterations ----
  {
    const std::string pass = "bench passphrase";
    const std::string pt = "bench plaintext";
    const size_t cap =
        ZAKANTO_KZSP_HEADER_LEN + pt.size() + ZAKANTO_AEAD_TAG_LEN;
    std::vector<uint8_t> sealed_sp(cap);
    std::vector<uint8_t> opened_sp(pt.size());
    size_t sp_len = 0, opened_sp_len = 0;

    LatencySamples<5> s_seal;
    run_op(s_seal, 5, [&] {
      zakanto_seal_kzsp(reinterpret_cast<const uint8_t *>(pass.data()),
                        pass.size(),
                        reinterpret_cast<const uint8_t *>(pt.data()), pt.size(),
                        sealed_sp.data(), sealed_sp.size(), &sp_len);
    });
    s_seal.report("zakanto_seal_kzsp");

    LatencySamples<5> s_unseal;
    run_op(s_unseal, 5, [&] {
      zakanto_unseal_kzsp(reinterpret_cast<const uint8_t *>(pass.data()),
                          pass.size(), sealed_sp.data(), sealed_sp.size(),
                          opened_sp.data(), opened_sp.size(), &opened_sp_len);
    });
    s_unseal.report("zakanto_unseal_kzsp");
  }
#endif
}

} // namespace bench
