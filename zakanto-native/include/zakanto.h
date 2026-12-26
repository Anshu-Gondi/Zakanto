// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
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

#ifndef ZAKANTO_H
#define ZAKANTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum ZakantoStatus {
  ZAKANTO_OK = 0,
  ZAKANTO_INVALID_ARG = 1,
  ZAKANTO_BUFFER_TOO_SMALL = 2,
  ZAKANTO_IO_ERROR = 3,
  ZAKANTO_MISMATCH = 4,
  ZAKANTO_INVALID_LICENSE = 5,
  ZAKANTO_INVALID_SIGNATURE = 6,
  ZAKANTO_EXPIRED_LICENSE = 7,
  ZAKANTO_CLOCK_ROLLBACK = 8,
  ZAKANTO_NOT_INITIALIZED = 9,
  ZAKANTO_AUTH_FAILED = 10,
  ZAKANTO_INVALID_ENVELOPE = 11
} ZakantoStatus;

enum ZakantoCpuFeatures {
  ZAKANTO_FEAT_SSE42 = 1u << 0,
  ZAKANTO_FEAT_AVX2 = 1u << 1,
  ZAKANTO_FEAT_AVX512 = 1u << 2,
  ZAKANTO_FEAT_NEON = 1u << 3,
  ZAKANTO_FEAT_DOTPROD = 1u << 4,
  ZAKANTO_FEAT_AES_NI = 1u << 5,
  ZAKANTO_FEAT_AMX = 1u << 6,
  ZAKANTO_FEAT_NEON_FP16 = 1u << 7,
  ZAKANTO_FEAT_SHA512 = 1u << 8
};

typedef struct ZakantoSignals {
  uint64_t simd_lanes;
  uint64_t cpu_count;
  uint64_t cpu_features;
  uint64_t machine_id_hash64;
  uint64_t first_run_unix_secs;
  uint64_t current_unix_secs;
  int32_t battery_percent;
  uint32_t battery_charging;
  uint64_t hw_entropy_seed;
} ZakantoSignals;

typedef struct ZakantoSealedKey {
  uint8_t bytes[32];
  uint64_t seal_tag;
  uint8_t _pad[24];
} ZakantoSealedKey;

typedef struct ZakantoLicenseResult {
  uint8_t license_id[16];
  uint8_t tier;
  uint8_t max_devices;
  uint64_t issued_unix;
  uint64_t expires_unix;
  uint8_t key[32];
} ZakantoLicenseResult;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define ZAKANTO_STATIC_ASSERT(expr, msg) _Static_assert(expr, msg)
#elif defined(__cplusplus) && __cplusplus >= 201103L
#define ZAKANTO_STATIC_ASSERT(expr, msg) static_assert(expr, msg)
#endif

#ifdef ZAKANTO_STATIC_ASSERT
ZAKANTO_STATIC_ASSERT(sizeof(ZakantoSignals) == 64,
                      "ZakantoSignals must be 64 bytes");
ZAKANTO_STATIC_ASSERT(sizeof(ZakantoSealedKey) == 64,
                      "ZakantoSealedKey must be 64 bytes");
ZAKANTO_STATIC_ASSERT(sizeof(ZakantoLicenseResult) == 72,
                      "ZakantoLicenseResult must be 72 bytes");
ZAKANTO_STATIC_ASSERT(offsetof(ZakantoLicenseResult, issued_unix) == 24,
                      "issued_unix offset");
ZAKANTO_STATIC_ASSERT(offsetof(ZakantoLicenseResult, expires_unix) == 32,
                      "expires_unix offset");
ZAKANTO_STATIC_ASSERT(offsetof(ZakantoLicenseResult, key) == 40, "key offset");
#endif

/* --- legacy v0.2.0 ABI --- */
int32_t
zakanto_collect_signals(uint64_t first_run_unix_secs,
                        uint64_t current_unix_secs, uint64_t machine_id_hash64,
                        int32_t battery_percent, uint32_t battery_charging,
                        uint64_t entropy_seed, ZakantoSignals *out_signals);

int32_t zakanto_derive_key(const ZakantoSignals *signals,
                           const uint8_t *domain_salt, size_t domain_salt_len,
                           const uint8_t *machine_id, size_t machine_id_len,
                           uint8_t *out_key32, size_t out_key32_len);

int32_t zakanto_verify_key_ct(const uint8_t *expected_key32,
                              const uint8_t *actual_key32, size_t key_len);

int32_t zakanto_unmask_word(const uint8_t *key32, size_t key_len,
                            uint64_t slot_index, uint64_t masked_word,
                            uint64_t *out_word);

/* --- v0.3.0 new ABI --- */
int32_t zakanto_verify_kzlc(const uint8_t *token, size_t token_len,
                            const uint8_t *public_key32, uint64_t now_unix);

int32_t zakanto_inspect_kzlc(const uint8_t *token, size_t token_len,
                             const uint8_t *public_key32, uint64_t now_unix,
                             uint8_t *out_license_id16, uint8_t *out_tier,
                             uint8_t *out_max_devices, uint64_t *out_issued,
                             uint64_t *out_expires);

const ZakantoSealedKey *zakanto_seal_binary_once(const uint8_t *key32);

int32_t zakanto_unmask_sealed_word(uint64_t slot_index, uint64_t masked_word,
                                   uint64_t *out_word);

int32_t zakanto_activate_license(const char *state_dir,
                                 const uint8_t *signed_token, size_t token_len,
                                 const uint8_t *public_key32,
                                 const uint8_t *domain_salt,
                                 size_t domain_salt_len, uint64_t now_unix,
                                 ZakantoLicenseResult *out_result);

int32_t zakanto_verify_startup(const char *state_dir,
                               const uint8_t *public_key32,
                               const uint8_t *domain_salt,
                               size_t domain_salt_len, uint64_t now_unix,
                               ZakantoLicenseResult *out_result);

int32_t zakanto_recover_binding(const char *state_dir,
                                const uint8_t *public_key32,
                                const uint8_t *domain_salt,
                                size_t domain_salt_len, uint64_t now_unix,
                                ZakantoLicenseResult *out_result);

int32_t zakanto_deactivate(const char *state_dir);

/* --- v0.3.0 AEAD encrypter (KZSP passphrase / KZSR X25519) --- */
/* KZSR: sealed-box style envelope. Confidentiality + integrity only;
   sender is NOT authenticated (anonymous). Sign the plaintext with
   Ed25519 if sender authentication is required. */

#define ZAKANTO_KZSP_HEADER_LEN 45
#define ZAKANTO_KZSR_HEADER_LEN 61
#define ZAKANTO_AEAD_TAG_LEN 16
#define ZAKANTO_X25519_KEY_LEN 32

int32_t zakanto_generate_x25519_keypair(uint8_t *out_pk32, uint8_t *out_sk32);

int32_t zakanto_seal_kzsr(const uint8_t *recipient_pk32,
                          const uint8_t *plaintext, size_t plaintext_len,
                          uint8_t *out_buf, size_t out_buf_len,
                          size_t *out_written);

int32_t zakanto_unseal_kzsr(const uint8_t *recipient_sk32,
                            const uint8_t *sealed, size_t sealed_len,
                            uint8_t *out_plaintext, size_t out_plaintext_len,
                            size_t *out_written);

int32_t zakanto_seal_kzsp(const uint8_t *passphrase, size_t passphrase_len,
                          const uint8_t *plaintext, size_t plaintext_len,
                          uint8_t *out_buf, size_t out_buf_len,
                          size_t *out_written);

int32_t zakanto_unseal_kzsp(const uint8_t *passphrase, size_t passphrase_len,
                            const uint8_t *sealed, size_t sealed_len,
                            uint8_t *out_plaintext, size_t out_plaintext_len,
                            size_t *out_written);

#ifdef __cplusplus
}
#endif

#if defined(__cplusplus)
namespace zakanto {
inline bool unmask_runtime_word(const ZakantoSealedKey &key,
                                uint64_t slot_index, uint64_t masked_word,
                                uint64_t &out_word) noexcept {
  return zakanto_unmask_word(key.bytes, 32, slot_index ^ key.seal_tag,
                             masked_word, &out_word) == ZAKANTO_OK;
}
} // namespace zakanto
#endif

#endif /* ZAKANTO_H */
