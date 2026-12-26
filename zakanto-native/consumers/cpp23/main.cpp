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

#include "zakanto.h"

#include "bench.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>


namespace fs = std::filesystem;

namespace {

bool check_status(const char *label, int32_t got, int32_t expected) {
  if (got != expected) {
    std::fprintf(stderr, "[FAIL] %s: expected status %d, got %d\n", label,
                 expected, got);
    return false;
  }
  return true;
}

bool read_file_bytes(const fs::path &path, std::vector<uint8_t> &out) {
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file.is_open()) {
    std::fprintf(stderr, "[FAIL] could not open fixture file: %s\n",
                 path.string().c_str());
    return false;
  }
  const std::streamsize size = file.tellg();
  if (size <= 0) {
    std::fprintf(stderr, "[FAIL] fixture file is empty: %s\n",
                 path.string().c_str());
    return false;
  }
  file.seekg(0, std::ios::beg);
  out.resize(static_cast<size_t>(size));
  if (!file.read(reinterpret_cast<char *>(out.data()), size)) {
    std::fprintf(stderr, "[FAIL] could not read fixture file: %s\n",
                 path.string().c_str());
    return false;
  }
  return true;
}

bool parse_u64(const char *text, uint64_t &out) {
  if (text == nullptr || *text == '\0') {
    return false;
  }
  errno = 0;
  char *end = nullptr;
  const unsigned long long val = std::strtoull(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0') {
    return false;
  }
  out = static_cast<uint64_t>(val);
  return true;
}

uint64_t current_unix_seconds() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto secs =
      std::chrono::duration_cast<std::chrono::seconds>(now).count();
  return secs > 0 ? static_cast<uint64_t>(secs) : 0ULL;
}

int run_compare_mode(const fs::path &left_path, const fs::path &right_path) {
  std::vector<uint8_t> left;
  std::vector<uint8_t> right;
  if (!read_file_bytes(left_path, left) ||
      !read_file_bytes(right_path, right)) {
    return 1;
  }
  if (left == right) {
    std::printf("[OK] BYTE-IDENTICAL (%zu bytes)\n", left.size());
    return 0;
  }
  std::fprintf(stderr, "[FAIL] DIFF (left=%zu bytes, right=%zu bytes)\n",
               left.size(), right.size());
  return 1;
}

bool run_positive_lifecycle_test(const fs::path &token_path,
                                 const fs::path &pubkey_path, uint64_t now_unix,
                                 const std::string &salt) {
  std::vector<uint8_t> token;
  std::vector<uint8_t> pubkey;
  if (!read_file_bytes(token_path, token) ||
      !read_file_bytes(pubkey_path, pubkey)) {
    return false;
  }
  if (pubkey.size() != 32) {
    std::fprintf(stderr, "[FAIL] public key must be 32 bytes, got %zu\n",
                 pubkey.size());
    return false;
  }

  if (!check_status("zakanto_verify_kzlc(fixture)",
                    zakanto_verify_kzlc(token.data(), token.size(),
                                        pubkey.data(), now_unix),
                    ZAKANTO_OK)) {
    return false;
  }

  std::array<uint8_t, 16> inspected_id{};
  uint8_t inspected_tier = 0;
  uint8_t inspected_max_devices = 0;
  uint64_t inspected_issued = 0;
  uint64_t inspected_expires = 0;
  if (!check_status("zakanto_inspect_kzlc(fixture)",
                    zakanto_inspect_kzlc(token.data(), token.size(),
                                         pubkey.data(), now_unix,
                                         inspected_id.data(), &inspected_tier,
                                         &inspected_max_devices,
                                         &inspected_issued, &inspected_expires),
                    ZAKANTO_OK)) {
    return false;
  }

  const fs::path state_dir =
      fs::temp_directory_path() / "zakanto_cpp23_lifecycle_smoke";
  std::error_code ec;
  fs::remove_all(state_dir, ec);
  fs::create_directories(state_dir, ec);
  const std::string state_dir_str = state_dir.string();

  ZakantoLicenseResult activated{};
  const int32_t act_rc = zakanto_activate_license(
      state_dir_str.c_str(), token.data(), token.size(), pubkey.data(),
      reinterpret_cast<const uint8_t *>(salt.data()), salt.size(), now_unix,
      &activated);
  if (!check_status("zakanto_activate_license", act_rc, ZAKANTO_OK)) {
    fs::remove_all(state_dir, ec);
    return false;
  }

  ZakantoLicenseResult startup{};
  const int32_t start_rc =
      zakanto_verify_startup(state_dir_str.c_str(), pubkey.data(),
                             reinterpret_cast<const uint8_t *>(salt.data()),
                             salt.size(), now_unix + 10ULL, &startup);
  if (!check_status("zakanto_verify_startup", start_rc, ZAKANTO_OK)) {
    fs::remove_all(state_dir, ec);
    return false;
  }

  if (std::memcmp(activated.license_id, startup.license_id,
                  sizeof(activated.license_id)) != 0 ||
      std::memcmp(activated.key, startup.key, sizeof(activated.key)) != 0 ||
      activated.tier != startup.tier ||
      activated.max_devices != startup.max_devices ||
      std::memcmp(inspected_id.data(), activated.license_id,
                  sizeof(inspected_id)) != 0 ||
      inspected_tier != activated.tier ||
      inspected_max_devices != activated.max_devices ||
      inspected_issued != activated.issued_unix ||
      inspected_expires != activated.expires_unix) {
    std::fprintf(
        stderr,
        "[FAIL] inspect/activate/startup license fields do not match\n");
    fs::remove_all(state_dir, ec);
    return false;
  }

  ZakantoLicenseResult recovered{};
  const int32_t rec_rc =
      zakanto_recover_binding(state_dir_str.c_str(), pubkey.data(),
                              reinterpret_cast<const uint8_t *>(salt.data()),
                              salt.size(), now_unix + 20ULL, &recovered);
  if (!check_status("zakanto_recover_binding", rec_rc, ZAKANTO_OK)) {
    fs::remove_all(state_dir, ec);
    return false;
  }

  const int32_t deact_rc = zakanto_deactivate(state_dir_str.c_str());
  fs::remove_all(state_dir, ec);
  if (!check_status("zakanto_deactivate(fixture)", deact_rc, ZAKANTO_OK)) {
    return false;
  }

  std::printf("[OK] positive-path license lifecycle passed (tier=%u, "
              "max_devices=%u, expires=%llu)\n",
              static_cast<unsigned>(startup.tier),
              static_cast<unsigned>(startup.max_devices),
              static_cast<unsigned long long>(startup.expires_unix));
  return true;
}

#ifdef ZAKANTO_HAS_ENCRYPTER
bool run_encrypter_smoke_test() {
  // --- KZSR: X25519 sealed-box roundtrip ---
  std::array<uint8_t, ZAKANTO_X25519_KEY_LEN> pk{};
  std::array<uint8_t, ZAKANTO_X25519_KEY_LEN> sk{};
  if (!check_status("zakanto_generate_x25519_keypair",
                    zakanto_generate_x25519_keypair(pk.data(), sk.data()),
                    ZAKANTO_OK)) {
    return false;
  }

  const std::string plaintext = "hello kinetib kzsr";
  const size_t kzsr_cap =
      ZAKANTO_KZSR_HEADER_LEN + plaintext.size() + ZAKANTO_AEAD_TAG_LEN;
  std::vector<uint8_t> sealed_buf(kzsr_cap);
  size_t sealed_len = 0;
  if (!check_status(
          "zakanto_seal_kzsr",
          zakanto_seal_kzsr(pk.data(),
                            reinterpret_cast<const uint8_t *>(plaintext.data()),
                            plaintext.size(), sealed_buf.data(),
                            sealed_buf.size(), &sealed_len),
          ZAKANTO_OK)) {
    return false;
  }
  if (sealed_len != kzsr_cap) {
    std::fprintf(stderr, "[FAIL] KZSR sealed length: expected %zu, got %zu\n",
                 kzsr_cap, sealed_len);
    return false;
  }

  std::vector<uint8_t> opened(plaintext.size());
  size_t opened_len = 0;
  if (!check_status("zakanto_unseal_kzsr",
                    zakanto_unseal_kzsr(sk.data(), sealed_buf.data(),
                                        sealed_buf.size(), opened.data(),
                                        opened.size(), &opened_len),
                    ZAKANTO_OK)) {
    return false;
  }
  if (opened_len != plaintext.size() ||
      std::memcmp(opened.data(), plaintext.data(), plaintext.size()) != 0) {
    std::fprintf(stderr, "[FAIL] KZSR roundtrip plaintext mismatch\n");
    return false;
  }

  // Tamper: flip a byte in the ephemeral_pk region → AuthenticationFailed
  sealed_buf[10] ^= 0x01U;
  if (!check_status("zakanto_unseal_kzsr(tamper)",
                    zakanto_unseal_kzsr(sk.data(), sealed_buf.data(),
                                        sealed_buf.size(), opened.data(),
                                        opened.size(), &opened_len),
                    ZAKANTO_AUTH_FAILED)) {
    return false;
  }

  // --- KZSP: Argon2id passphrase roundtrip ---
  const std::string passphrase = "correct horse battery staple";
  const size_t kzsp_cap =
      ZAKANTO_KZSP_HEADER_LEN + plaintext.size() + ZAKANTO_AEAD_TAG_LEN;
  std::vector<uint8_t> sealed_sp(kzsp_cap);
  size_t sp_len = 0;
  if (!check_status("zakanto_seal_kzsp",
                    zakanto_seal_kzsp(
                        reinterpret_cast<const uint8_t *>(passphrase.data()),
                        passphrase.size(),
                        reinterpret_cast<const uint8_t *>(plaintext.data()),
                        plaintext.size(), sealed_sp.data(), sealed_sp.size(),
                        &sp_len),
                    ZAKANTO_OK)) {
    return false;
  }
  if (sp_len != kzsp_cap) {
    std::fprintf(stderr, "[FAIL] KZSP sealed length: expected %zu, got %zu\n",
                 kzsp_cap, sp_len);
    return false;
  }

  std::vector<uint8_t> opened_sp(plaintext.size());
  size_t opened_sp_len = 0;
  if (!check_status("zakanto_unseal_kzsp",
                    zakanto_unseal_kzsp(
                        reinterpret_cast<const uint8_t *>(passphrase.data()),
                        passphrase.size(), sealed_sp.data(), sealed_sp.size(),
                        opened_sp.data(), opened_sp.size(), &opened_sp_len),
                    ZAKANTO_OK)) {
    return false;
  }
  if (opened_sp_len != plaintext.size() ||
      std::memcmp(opened_sp.data(), plaintext.data(), plaintext.size()) != 0) {
    std::fprintf(stderr, "[FAIL] KZSP roundtrip plaintext mismatch\n");
    return false;
  }

  // Tamper: flip a byte in the salt region → AuthenticationFailed
  sealed_sp[10] ^= 0x01U;
  if (!check_status("zakanto_unseal_kzsp(tamper)",
                    zakanto_unseal_kzsp(
                        reinterpret_cast<const uint8_t *>(passphrase.data()),
                        passphrase.size(), sealed_sp.data(), sealed_sp.size(),
                        opened_sp.data(), opened_sp.size(), &opened_sp_len),
                    ZAKANTO_AUTH_FAILED)) {
    return false;
  }

  // Wrong passphrase → AuthenticationFailed
  if (!check_status("zakanto_unseal_kzsp(wrong passphrase)",
                    zakanto_unseal_kzsp(
                        reinterpret_cast<const uint8_t *>("wrong passphrase"),
                        16, sealed_sp.data(), sealed_sp.size(),
                        opened_sp.data(), opened_sp.size(), &opened_sp_len),
                    ZAKANTO_AUTH_FAILED)) {
    return false;
  }

  std::printf("[OK] encrypter KZSR + KZSP roundtrip + tamper-reject passed\n");
  return true;
}
#endif

} // namespace

int main(int argc, char **argv) {
  if (argc >= 4 && std::string_view(argv[1]) == "--compare") {
    return run_compare_mode(argv[2], argv[3]);
  }

  if (argc >= 4 && std::string_view(argv[1]) == "--bench") {
    std::vector<uint8_t> token;
    std::vector<uint8_t> pubkey;
    if (!read_file_bytes(argv[2], token) || !read_file_bytes(argv[3], pubkey)) {
      return 1;
    }
    bench::run_ffi_benchmarks(token, pubkey);
    return 0;
  }

  // 1. Legacy v0.2.0 signals + key derivation + CT verify + unmask
  ZakantoSignals sig{};
  const int32_t sig_rc =
      zakanto_collect_signals(1700000000ULL, 1750000000ULL,
                              0x1122334455667788ULL, 90, 1U, 0x4242ULL, &sig);
  if (!check_status("zakanto_collect_signals", sig_rc, ZAKANTO_OK)) {
    return 1;
  }

  const std::string salt = "kinetib.prod";
  std::array<uint8_t, 32> key_a{};
  std::array<uint8_t, 32> key_b{};

  const int32_t k_rc_a =
      zakanto_derive_key(&sig, reinterpret_cast<const uint8_t *>(salt.data()),
                         salt.size(), nullptr, 0, key_a.data(), key_a.size());
  const int32_t k_rc_b =
      zakanto_derive_key(&sig, reinterpret_cast<const uint8_t *>(salt.data()),
                         salt.size(), nullptr, 0, key_b.data(), key_b.size());
  if (!check_status("zakanto_derive_key(a)", k_rc_a, ZAKANTO_OK) ||
      !check_status("zakanto_derive_key(b)", k_rc_b, ZAKANTO_OK)) {
    return 1;
  }

  if (!check_status(
          "zakanto_verify_key_ct(match)",
          zakanto_verify_key_ct(key_a.data(), key_b.data(), key_a.size()),
          ZAKANTO_OK)) {
    return 1;
  }

  key_b[15] ^= 0x01U;
  if (!check_status(
          "zakanto_verify_key_ct(mismatch)",
          zakanto_verify_key_ct(key_a.data(), key_b.data(), key_a.size()),
          ZAKANTO_MISMATCH)) {
    return 1;
  }

  const uint64_t secret = 0x0FEDCBA987654321ULL;
  uint64_t masked = 0;
  uint64_t restored = 0;
  if (!check_status("mask",
                    zakanto_unmask_word(key_a.data(), key_a.size(), 9ULL,
                                        secret, &masked),
                    ZAKANTO_OK) ||
      !check_status("unmask",
                    zakanto_unmask_word(key_a.data(), key_a.size(), 9ULL,
                                        masked, &restored),
                    ZAKANTO_OK)) {
    return 1;
  }
  if (masked == secret || restored != secret) {
    std::fprintf(stderr, "[FAIL] word mask round-trip failed\n");
    return 1;
  }

  // 2. v0.3.0 token/seal ABI symbol + negative-path checks
  std::array<uint8_t, 32> dummy_pk{};
  dummy_pk.fill(0x5AU);
  const std::array<uint8_t, 8> short_token{1, 2, 3, 4, 5, 6, 7, 8};
  const uint64_t host_now = current_unix_seconds();
  const int32_t tok_rc = zakanto_verify_kzlc(
      short_token.data(), short_token.size(), dummy_pk.data(),
      host_now > 0 ? host_now : 1750000000ULL);
  if (!check_status("zakanto_verify_kzlc(short)", tok_rc,
                    ZAKANTO_INVALID_LICENSE)) {
    return 1;
  }

  const ZakantoSealedKey *sealed = zakanto_seal_binary_once(key_a.data());
  if (sealed == nullptr) {
    std::fprintf(stderr, "[FAIL] zakanto_seal_binary_once returned null\n");
    return 1;
  }

  uint64_t sealed_out = 0;
  const int32_t sealed_rc =
      zakanto_unmask_sealed_word(1ULL, 0xAABBCCDDEEFF0011ULL, &sealed_out);
  if (sealed_rc != ZAKANTO_OK && sealed_rc != ZAKANTO_MISMATCH) {
    std::fprintf(stderr, "[FAIL] zakanto_unmask_sealed_word unexpected rc=%d\n",
                 sealed_rc);
    return 1;
  }

  // 2b. Encrypter smoke test (gated on -DZAKANTO_ENABLE_ENCRYPTER=ON)
#ifdef ZAKANTO_HAS_ENCRYPTER
  if (!run_encrypter_smoke_test()) {
    return 1;
  }
#else
  std::printf("[SKIP] encrypter smoke test (build with "
              "-DZAKANTO_ENABLE_ENCRYPTER=ON)\n");
#endif

  // 3. Optional positive-path lifecycle check using fixture .kzlc + 32-byte
  // pubkey
  if (argc >= 3) {
    uint64_t now_unix = host_now > 0 ? host_now : 1750000000ULL;
    if (argc >= 4 && !parse_u64(argv[3], now_unix)) {
      std::fprintf(stderr, "[FAIL] invalid now_unix argument: %s\n", argv[3]);
      return 1;
    }
    if (!run_positive_lifecycle_test(argv[1], argv[2], now_unix, salt)) {
      return 1;
    }
  } else {
    std::printf("[SKIP] positive-path lifecycle test (pass <token.kzlc> "
                "<pubkey.bin> [now_unix])\n");
  }

  // 4. Lifecycle cleanup check on an isolated temp state directory
  const fs::path state_dir = fs::temp_directory_path() / "zakanto_cpp23_smoke";
  fs::create_directories(state_dir);
  const std::string state_dir_str = state_dir.string();
  const int32_t deact_rc = zakanto_deactivate(state_dir_str.c_str());
  std::error_code ec;
  fs::remove_all(state_dir, ec);
  if (deact_rc != ZAKANTO_OK && deact_rc != ZAKANTO_IO_ERROR) {
    std::fprintf(stderr, "[FAIL] zakanto_deactivate unexpected rc=%d\n",
                 deact_rc);
    return 1;
  }

  std::printf("[OK] zakanto_cpp23_consumer ABI smoke checks passed\n");
  return 0;
}
