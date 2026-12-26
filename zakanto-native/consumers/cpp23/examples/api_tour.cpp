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

#include "zakanto.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <vector>

namespace {

uint64_t now_unix_seconds() {
  const auto secs = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
  return secs > 0 ? static_cast<uint64_t>(secs) : 0ULL;
}

void demo_signals_and_kdf(const std::string_view salt) {
  ZakantoSignals sig{};
  const int32_t sig_rc = zakanto_collect_signals(
      1700000000ULL, 1750000000ULL, 0x1122334455667788ULL, 90, 1U, 0x4242ULL,
      &sig);
  if (sig_rc != ZAKANTO_OK) {
    std::fprintf(stderr, "collect_signals failed (rc=%d); skipping KDF tour\n",
                 sig_rc);
    return;
  }

  std::array<uint8_t, 32> key_a{};
  std::array<uint8_t, 32> key_b{};
  const int32_t kdf_a_rc = zakanto_derive_key(
      &sig, reinterpret_cast<const uint8_t *>(salt.data()), salt.size(),
      nullptr, 0, key_a.data(), key_a.size());
  const int32_t kdf_b_rc = zakanto_derive_key(
      &sig, reinterpret_cast<const uint8_t *>(salt.data()), salt.size(),
      nullptr, 0, key_b.data(), key_b.size());
  std::printf("derive_key rc: a=%d, b=%d\n", kdf_a_rc, kdf_b_rc);

  const int32_t match_rc =
      zakanto_verify_key_ct(key_a.data(), key_b.data(), key_a.size());
  std::printf("key match status: %d\n", match_rc);

  constexpr uint64_t kFeatureFlag = 0x0FEDCBA987654321ULL;
  uint64_t masked = 0;
  uint64_t unmasked = 0;
  const int32_t mask_rc = zakanto_unmask_word(
      key_a.data(), key_a.size(), 9ULL, kFeatureFlag, &masked);
  if (mask_rc == ZAKANTO_OK) {
    const int32_t unmask_rc = zakanto_unmask_word(
        key_a.data(), key_a.size(), 9ULL, masked, &unmasked);
    std::printf("unmask rc: %d, unmasked == original: %d\n", unmask_rc,
                unmasked == kFeatureFlag);
  } else {
    std::printf("mask word failed (rc=%d)\n", mask_rc);
  }

  if (const ZakantoSealedKey *sealed = zakanto_seal_binary_once(key_a.data());
      sealed != nullptr) {
    uint64_t word = 0;
    const int32_t rc =
        zakanto_unmask_sealed_word(1ULL, 0xAABBCCDDEEFF0011ULL, &word);
    std::printf("sealed word unmask rc: %d (val=0x%llx)\n", rc,
                static_cast<unsigned long long>(word));
  } else {
    std::printf("seal_binary_once returned null\n");
  }
}

void demo_token_and_lifecycle(const char *state_dir,
                              const std::array<uint8_t, 32> &pubkey,
                              const uint8_t *token, size_t token_len,
                              const std::string_view salt, uint64_t now_unix) {
  const int32_t verify_rc =
      zakanto_verify_kzlc(token, token_len, pubkey.data(), now_unix);
  std::printf("verify_kzlc rc: %d\n", verify_rc);

  std::array<uint8_t, 16> license_id{};
  uint8_t tier = 0;
  uint8_t max_devices = 0;
  uint64_t issued_unix = 0;
  uint64_t expires_unix = 0;
  const int32_t inspect_rc = zakanto_inspect_kzlc(
      token, token_len, pubkey.data(), now_unix, license_id.data(), &tier,
      &max_devices, &issued_unix, &expires_unix);
  std::printf("inspect_kzlc rc: %d (tier=%u, max_devices=%u)\n", inspect_rc,
              static_cast<unsigned>(tier),
              static_cast<unsigned>(max_devices));

  ZakantoLicenseResult activated{};
  const int32_t act_rc = zakanto_activate_license(
      state_dir, token, token_len, pubkey.data(),
      reinterpret_cast<const uint8_t *>(salt.data()), salt.size(), now_unix,
      &activated);
  std::printf("activate_license rc: %d\n", act_rc);

  ZakantoLicenseResult startup{};
  const int32_t start_rc = zakanto_verify_startup(
      state_dir, pubkey.data(), reinterpret_cast<const uint8_t *>(salt.data()),
      salt.size(), now_unix + 10ULL, &startup);
  std::printf("verify_startup rc: %d\n", start_rc);

  ZakantoLicenseResult recovered{};
  const int32_t rec_rc = zakanto_recover_binding(
      state_dir, pubkey.data(), reinterpret_cast<const uint8_t *>(salt.data()),
      salt.size(), now_unix + 20ULL, &recovered);
  std::printf("recover_binding rc: %d\n", rec_rc);

  const int32_t deact_rc = zakanto_deactivate(state_dir);
  std::printf("deactivate rc: %d\n", deact_rc);
}

#ifdef ZAKANTO_HAS_ENCRYPTER
void demo_encrypter() {
  std::array<uint8_t, ZAKANTO_X25519_KEY_LEN> pk{};
  std::array<uint8_t, ZAKANTO_X25519_KEY_LEN> sk{};
  const int32_t kp_rc = zakanto_generate_x25519_keypair(pk.data(), sk.data());
  if (kp_rc != ZAKANTO_OK) {
    std::fprintf(stderr, "generate_x25519_keypair failed (rc=%d)\n", kp_rc);
    return;
  }

  const std::string_view msg = "zakanto-payload";
  std::vector<uint8_t> kzr_out(ZAKANTO_KZSR_HEADER_LEN + msg.size() +
                               ZAKANTO_AEAD_TAG_LEN);
  size_t kzr_len = 0;
  const int32_t seal_sr_rc = zakanto_seal_kzsr(
      pk.data(), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
      kzr_out.data(), kzr_out.size(), &kzr_len);
  if (seal_sr_rc == ZAKANTO_OK) {
    std::vector<uint8_t> plain(msg.size());
    size_t plain_len = 0;
    const int32_t unseal_sr_rc =
        zakanto_unseal_kzsr(sk.data(), kzr_out.data(), kzr_len, plain.data(),
                            plain.size(), &plain_len);
    const bool match =
        (unseal_sr_rc == ZAKANTO_OK && plain_len == msg.size() &&
         std::memcmp(plain.data(), msg.data(), msg.size()) == 0);
    std::printf("kzsr roundtrip rc: seal=%d, unseal=%d, match=%d\n",
                seal_sr_rc, unseal_sr_rc, match ? 1 : 0);
  } else {
    std::printf("kzsr seal rc: %d\n", seal_sr_rc);
  }

  const std::string_view pass = "example-passphrase";
  std::vector<uint8_t> kzp_out(ZAKANTO_KZSP_HEADER_LEN + msg.size() +
                               ZAKANTO_AEAD_TAG_LEN);
  size_t kzp_len = 0;
  const int32_t seal_sp_rc = zakanto_seal_kzsp(
      reinterpret_cast<const uint8_t *>(pass.data()), pass.size(),
      reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
      kzp_out.data(), kzp_out.size(), &kzp_len);
  if (seal_sp_rc == ZAKANTO_OK) {
    std::vector<uint8_t> plain(msg.size());
    size_t plain_len = 0;
    const int32_t unseal_sp_rc =
        zakanto_unseal_kzsp(reinterpret_cast<const uint8_t *>(pass.data()),
                            pass.size(), kzp_out.data(), kzp_len, plain.data(),
                            plain.size(), &plain_len);
    const bool match =
        (unseal_sp_rc == ZAKANTO_OK && plain_len == msg.size() &&
         std::memcmp(plain.data(), msg.data(), msg.size()) == 0);
    std::printf("kzsp roundtrip rc: seal=%d, unseal=%d, match=%d\n",
                seal_sp_rc, unseal_sp_rc, match ? 1 : 0);
  } else {
    std::printf("kzsp seal rc: %d\n", seal_sp_rc);
  }
}
#endif

} // namespace

int main() {
  constexpr std::string_view kSalt = "kinetib.prod";
  const uint64_t now_unix = now_unix_seconds();

  demo_signals_and_kdf(kSalt);

  // Placeholder zero pubkey and 8-byte token: expect rc=5 (ZAKANTO_INVALID_LICENSE)
  // on token/lifecycle calls until replaced with real .kzlc and key material.
  std::array<uint8_t, 32> pubkey{};
  constexpr std::array<uint8_t, 8> kSampleToken{1, 2, 3, 4, 5, 6, 7, 8};
  demo_token_and_lifecycle("/var/lib/zakanto/state", pubkey,
                           kSampleToken.data(), kSampleToken.size(), kSalt,
                           now_unix);

#ifdef ZAKANTO_HAS_ENCRYPTER
  demo_encrypter();
#endif
  return 0;
}
