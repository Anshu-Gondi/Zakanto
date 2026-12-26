// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
/* Zakanto — local-first licensing, cryptographic token verification,
 * and hardware-binding SDK.
 *
 * Copyright (C) 2026 Anshu Gondi
 *
 * This file is part of Zakanto v0.3.0 and later editions (covering
 * the native Zig/C-ABI core, language consumers/wrappers, and
 * compatibility shims). It is dual-licensed under the GNU General
 * Public License v3 (GPLv3) OR the Zakanto Commercial License — see
 * LICENSE and COMMERCIAL-LICENSE.md at the repository root. */

#define _POSIX_C_SOURCE 200809L

#include "zakanto.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#endif

#ifndef ZAKANTO_X25519_KEY_LEN
#define ZAKANTO_X25519_KEY_LEN 32u
#endif
#ifndef ZAKANTO_KZSR_HEADER_LEN
#define ZAKANTO_KZSR_HEADER_LEN 61u
#endif
#ifndef ZAKANTO_KZSP_HEADER_LEN
#define ZAKANTO_KZSP_HEADER_LEN 45u
#endif
#ifndef ZAKANTO_AEAD_TAG_LEN
#define ZAKANTO_AEAD_TAG_LEN 16u
#endif

static uint64_t now_unix_seconds(void) {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_diff_100ns = 11644473600ULL * 10000000ULL;
    return ticks > epoch_diff_100ns ? (ticks - epoch_diff_100ns) / 10000000ULL : 0ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec;
#endif
}

static void demo_signals_and_kdf(const char *salt) {
    const size_t salt_len = strlen(salt);

    ZakantoSignals sig;
    memset(&sig, 0, sizeof(sig));
    const int sig_rc = zakanto_collect_signals(1700000000ULL, 1750000000ULL,
                                             0x1122334455667788ULL, 90, 1U,
                                             0x4242ULL, &sig);
    if (sig_rc != ZAKANTO_OK) {
        fprintf(stderr, "collect_signals failed (rc=%d); skipping KDF tour\n", sig_rc);
        return;
    }

    uint8_t key_a[32] = {0};
    uint8_t key_b[32] = {0};
    const int kdf_a_rc = zakanto_derive_key(&sig, (const uint8_t *)salt, salt_len,
                                            NULL, 0, key_a, sizeof(key_a));
    const int kdf_b_rc = zakanto_derive_key(&sig, (const uint8_t *)salt, salt_len,
                                            NULL, 0, key_b, sizeof(key_b));
    printf("derive_key rc: a=%d, b=%d\n", kdf_a_rc, kdf_b_rc);

    const int match_rc = zakanto_verify_key_ct(key_a, key_b, sizeof(key_a));
    printf("key match status: %d\n", match_rc);

    const uint64_t feature_flag = 0x0FEDCBA987654321ULL;
    uint64_t masked = 0;
    uint64_t unmasked = 0;
    const int mask_rc = zakanto_unmask_word(key_a, sizeof(key_a), 9ULL,
                                            feature_flag, &masked);
    if (mask_rc == ZAKANTO_OK) {
        const int unmask_rc = zakanto_unmask_word(key_a, sizeof(key_a), 9ULL,
                                                masked, &unmasked);
        printf("unmask rc: %d, unmasked == original: %d\n",
               unmask_rc, unmasked == feature_flag ? 1 : 0);
    } else {
        printf("mask word failed (rc=%d)\n", mask_rc);
    }

    const ZakantoSealedKey *sealed = zakanto_seal_binary_once(key_a);
    if (sealed != NULL) {
        uint64_t word = 0;
        const int rc = zakanto_unmask_sealed_word(1ULL, 0xAABBCCDDEEFF0011ULL, &word);
        printf("sealed word unmask rc: %d (val=0x%llx)\n",
               rc, (unsigned long long)word);
    } else {
        printf("seal_binary_once returned null\n");
    }
}

static void demo_token_and_lifecycle(const char *state_dir,
                                     const uint8_t pubkey[32],
                                     const uint8_t *token,
                                     size_t token_len,
                                     const char *salt,
                                     uint64_t now_unix) {
    const size_t salt_len = strlen(salt);

    const int verify_rc = zakanto_verify_kzlc(token, token_len, pubkey, now_unix);
    printf("verify_kzlc rc: %d\n", verify_rc);

    uint8_t license_id[16] = {0};
    uint8_t tier = 0;
    uint8_t max_devices = 0;
    uint64_t issued_unix = 0;
    uint64_t expires_unix = 0;
    const int inspect_rc = zakanto_inspect_kzlc(token, token_len, pubkey, now_unix,
                                                license_id, &tier, &max_devices,
                                                &issued_unix, &expires_unix);
    printf("inspect_kzlc rc: %d (tier=%u, max_devices=%u)\n",
           inspect_rc, (unsigned)tier, (unsigned)max_devices);

    ZakantoLicenseResult activated;
    memset(&activated, 0, sizeof(activated));
    const int act_rc = zakanto_activate_license(state_dir, token, token_len, pubkey,
                                                (const uint8_t *)salt, salt_len,
                                                now_unix, &activated);
    printf("activate_license rc: %d\n", act_rc);

    ZakantoLicenseResult startup;
    memset(&startup, 0, sizeof(startup));
    const int start_rc = zakanto_verify_startup(state_dir, pubkey,
                                                (const uint8_t *)salt, salt_len,
                                                now_unix + 10ULL, &startup);
    printf("verify_startup rc: %d\n", start_rc);

    ZakantoLicenseResult recovered;
    memset(&recovered, 0, sizeof(recovered));
    const int rec_rc = zakanto_recover_binding(state_dir, pubkey,
                                               (const uint8_t *)salt, salt_len,
                                               now_unix + 20ULL, &recovered);
    printf("recover_binding rc: %d\n", rec_rc);

    const int deact_rc = zakanto_deactivate(state_dir);
    printf("deactivate rc: %d\n", deact_rc);
}

#if defined(ZAKANTO_HAS_ENCRYPTER)
static void demo_encrypter(void) {
    uint8_t pk[ZAKANTO_X25519_KEY_LEN] = {0};
    uint8_t sk[ZAKANTO_X25519_KEY_LEN] = {0};
    const int kp_rc = zakanto_generate_x25519_keypair(pk, sk);
    if (kp_rc != ZAKANTO_OK) {
        fprintf(stderr, "generate_x25519_keypair failed (rc=%d)\n", kp_rc);
        return;
    }

    const char *msg = "zakanto-payload";
    const size_t msg_len = strlen(msg);
    const size_t kzr_cap = ZAKANTO_KZSR_HEADER_LEN + msg_len + ZAKANTO_AEAD_TAG_LEN;
    uint8_t *kzr_out = (uint8_t *)malloc(kzr_cap);
    uint8_t *plain = (uint8_t *)malloc(msg_len);
    if (!kzr_out || !plain) {
        free(kzr_out);
        free(plain);
        return;
    }

    size_t kzr_len = 0;
    const int seal_sr_rc = zakanto_seal_kzsr(pk, (const uint8_t *)msg, msg_len,
                                           kzr_out, kzr_cap, &kzr_len);
    if (seal_sr_rc == ZAKANTO_OK) {
        size_t plain_len = 0;
        const int unseal_sr_rc = zakanto_unseal_kzsr(sk, kzr_out, kzr_len,
                                                     plain, msg_len, &plain_len);
        const bool match = (unseal_sr_rc == ZAKANTO_OK &&
                            plain_len == msg_len &&
                            memcmp(plain, msg, msg_len) == 0);
        printf("kzsr roundtrip rc: seal=%d, unseal=%d, match=%d\n",
               seal_sr_rc, unseal_sr_rc, match ? 1 : 0);
    } else {
        printf("kzsr seal rc: %d\n", seal_sr_rc);
    }
    free(kzr_out);

    const char *pass = "example-passphrase";
    const size_t pass_len = strlen(pass);
    const size_t kzp_cap = ZAKANTO_KZSP_HEADER_LEN + msg_len + ZAKANTO_AEAD_TAG_LEN;
    uint8_t *kzp_out = (uint8_t *)malloc(kzp_cap);
    if (!kzp_out) {
        free(plain);
        return;
    }

    size_t kzp_len = 0;
    const int seal_sp_rc = zakanto_seal_kzsp((const uint8_t *)pass, pass_len,
                                           (const uint8_t *)msg, msg_len,
                                           kzp_out, kzp_cap, &kzp_len);
    if (seal_sp_rc == ZAKANTO_OK) {
        size_t plain_len = 0;
        const int unseal_sp_rc = zakanto_unseal_kzsp((const uint8_t *)pass, pass_len,
                                                     kzp_out, kzp_len,
                                                     plain, msg_len, &plain_len);
        const bool match = (unseal_sp_rc == ZAKANTO_OK &&
                            plain_len == msg_len &&
                            memcmp(plain, msg, msg_len) == 0);
        printf("kzsp roundtrip rc: seal=%d, unseal=%d, match=%d\n",
               seal_sp_rc, unseal_sp_rc, match ? 1 : 0);
    } else {
        printf("kzsp seal rc: %d\n", seal_sp_rc);
    }

    free(kzp_out);
    free(plain);
}
#endif

int main(void) {
    const char *salt = "kinetib.prod";
    const uint64_t now_unix = now_unix_seconds();

    demo_signals_and_kdf(salt);

    /* Placeholder zero pubkey and 8-byte token: expect rc=5 (ZAKANTO_INVALID_LICENSE)
     * on token/lifecycle calls until replaced with real .kzlc and key material. */
    const uint8_t pubkey[32] = {0};
    const uint8_t sample_token[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    demo_token_and_lifecycle("/var/lib/zakanto/state", pubkey,
                             sample_token, sizeof(sample_token),
                             salt, now_unix);

#if defined(ZAKANTO_HAS_ENCRYPTER)
    demo_encrypter();
#endif
    return 0;
}
