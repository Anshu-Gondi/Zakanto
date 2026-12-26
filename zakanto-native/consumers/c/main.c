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
 * LICENSE and COMMERCIAL-LICENSE.md at the repository root.
 *
 * Zakanto v0.2.1 and all earlier versions remain licensed under
 * Apache-2.0 (see the LICENSE file at the v0.2.1 tag). This
 * GPLv3 license does not apply retroactively to those releases. */

#define _POSIX_C_SOURCE 200809L

#include "zakanto.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <direct.h>
#include <windows.h>
#define zakanto_mkdir(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define zakanto_mkdir(path) mkdir((path), 0755)
#endif

void zakanto_run_ffi_benchmarks(const uint8_t *token, size_t token_len,
                                const uint8_t *pubkey, size_t pubkey_len);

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

static uint64_t current_unix_seconds(void) {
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

static bool check_status(const char *label, int got, int expected) {
    if (got != expected) {
        fprintf(stderr, "[FAIL] %s: expected status %d, got %d\n", label, expected, got);
        return false;
    }
    return true;
}

static bool read_file_bytes(const char *path, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long sz = ftell(fp);
    if (sz <= 0) {
        fclose(fp);
        return false;
    }
    rewind(fp);

    size_t len = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) {
        fclose(fp);
        return false;
    }
    size_t nread = fread(buf, 1, len, fp);
    fclose(fp);
    if (nread != len) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = len;
    return true;
}

static int run_compare_mode(const char *left_path, const char *right_path) {
    uint8_t *left = NULL;
    uint8_t *right = NULL;
    size_t left_len = 0;
    size_t right_len = 0;

    if (!read_file_bytes(left_path, &left, &left_len)) {
        fprintf(stderr, "[FAIL] could not open fixture file: %s\n", left_path);
        return 1;
    }
    if (!read_file_bytes(right_path, &right, &right_len)) {
        fprintf(stderr, "[FAIL] could not open fixture file: %s\n", right_path);
        free(left);
        return 1;
    }

    int rc = 1;
    if (left_len == right_len && memcmp(left, right, left_len) == 0) {
        printf("[OK] BYTE-IDENTICAL (%zu bytes)\n", left_len);
        rc = 0;
    } else {
        fprintf(stderr, "[FAIL] DIFF (left=%zu bytes, right=%zu bytes)\n", left_len, right_len);
    }

    free(left);
    free(right);
    return rc;
}

static void cleanup_dir_best_effort(const char *dir) {
#if defined(_WIN32)
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rmdir /s /q \"%s\" >NUL 2>&1", dir);
    (void)system(cmd);
#else
    char path[512];
    const char *files[] = {"state.bin", "binding.bin", "license.bin", "lock"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
        (void)unlink(path);
    }
    (void)rmdir(dir);
#endif
}

static bool run_positive_lifecycle_test(const char *token_path,
                                        const char *pubkey_path,
                                        uint64_t now_unix,
                                        const char *salt) {
    uint8_t *token = NULL;
    uint8_t *pubkey = NULL;
    size_t token_len = 0;
    size_t pubkey_len = 0;

    if (!read_file_bytes(token_path, &token, &token_len)) {
        fprintf(stderr, "[FAIL] could not open token: %s\n", token_path);
        return false;
    }
    if (!read_file_bytes(pubkey_path, &pubkey, &pubkey_len)) {
        fprintf(stderr, "[FAIL] could not open pubkey: %s\n", pubkey_path);
        free(token);
        return false;
    }
    if (pubkey_len != 32) {
        fprintf(stderr, "[FAIL] public key must be 32 bytes, got %zu\n", pubkey_len);
        free(token);
        free(pubkey);
        return false;
    }

    bool ok = false;
    const char *state_dir =
#if defined(_WIN32)
        "C:\\Windows\\Temp\\zakanto_c_lifecycle_smoke";
#else
        "/tmp/zakanto_c_lifecycle_smoke";
#endif

    int rc = zakanto_verify_kzlc(token, token_len, pubkey, now_unix);
    if (!check_status("zakanto_verify_kzlc(fixture)", rc, ZAKANTO_OK)) {
        goto done;
    }

    uint8_t inspected_id[16] = {0};
    uint8_t inspected_tier = 0;
    uint8_t inspected_max_devices = 0;
    uint64_t inspected_issued = 0;
    uint64_t inspected_expires = 0;
    rc = zakanto_inspect_kzlc(token, token_len, pubkey, now_unix,
                              inspected_id, &inspected_tier, &inspected_max_devices,
                              &inspected_issued, &inspected_expires);
    if (!check_status("zakanto_inspect_kzlc(fixture)", rc, ZAKANTO_OK)) {
        goto done;
    }

    cleanup_dir_best_effort(state_dir);
    (void)zakanto_mkdir(state_dir);

    ZakantoLicenseResult activated;
    memset(&activated, 0, sizeof(activated));
    rc = zakanto_activate_license(state_dir, token, token_len, pubkey,
                                  (const uint8_t *)salt, strlen(salt),
                                  now_unix, &activated);
    if (!check_status("zakanto_activate_license", rc, ZAKANTO_OK)) {
        goto cleanup;
    }

    ZakantoLicenseResult startup;
    memset(&startup, 0, sizeof(startup));
    rc = zakanto_verify_startup(state_dir, pubkey,
                                (const uint8_t *)salt, strlen(salt),
                                now_unix + 10, &startup);
    if (!check_status("zakanto_verify_startup", rc, ZAKANTO_OK)) {
        goto cleanup;
    }

    if (memcmp(activated.license_id, startup.license_id, sizeof(activated.license_id)) != 0 ||
        memcmp(activated.key, startup.key, sizeof(activated.key)) != 0 ||
        activated.tier != startup.tier ||
        activated.max_devices != startup.max_devices ||
        memcmp(inspected_id, activated.license_id, sizeof(inspected_id)) != 0 ||
        inspected_tier != activated.tier ||
        inspected_max_devices != activated.max_devices ||
        inspected_issued != activated.issued_unix ||
        inspected_expires != activated.expires_unix) {
        fprintf(stderr, "[FAIL] inspect/activate/startup license fields do not match\n");
        goto cleanup;
    }

    ZakantoLicenseResult recovered;
    memset(&recovered, 0, sizeof(recovered));
    rc = zakanto_recover_binding(state_dir, pubkey,
                                 (const uint8_t *)salt, strlen(salt),
                                 now_unix + 20, &recovered);
    if (!check_status("zakanto_recover_binding", rc, ZAKANTO_OK)) {
        goto cleanup;
    }

    rc = zakanto_deactivate(state_dir);
    if (!check_status("zakanto_deactivate(fixture)", rc, ZAKANTO_OK)) {
        goto cleanup;
    }

    printf("[OK] positive-path license lifecycle passed (tier=%u, max_devices=%u, expires=%llu)\n",
           (unsigned)startup.tier, (unsigned)startup.max_devices,
           (unsigned long long)startup.expires_unix);
    ok = true;

cleanup:
    cleanup_dir_best_effort(state_dir);
done:
    free(token);
    free(pubkey);
    return ok;
}

#if defined(ZAKANTO_HAS_ENCRYPTER)
static bool run_encrypter_smoke_test(void) {
    uint8_t pk[ZAKANTO_X25519_KEY_LEN] = {0};
    uint8_t sk[ZAKANTO_X25519_KEY_LEN] = {0};
    int rc = zakanto_generate_x25519_keypair(pk, sk);
    if (!check_status("zakanto_generate_x25519_keypair", rc, ZAKANTO_OK)) {
        return false;
    }

    const uint8_t plaintext[] = "hello kinetib kzsr";
    const size_t plaintext_len = sizeof(plaintext) - 1;
    const size_t kzsr_cap = ZAKANTO_KZSR_HEADER_LEN + plaintext_len + ZAKANTO_AEAD_TAG_LEN;
    uint8_t *sealed = (uint8_t *)malloc(kzsr_cap);
    uint8_t *opened = (uint8_t *)malloc(plaintext_len);
    if (!sealed || !opened) {
        free(sealed);
        free(opened);
        return false;
    }

    size_t sealed_len = 0;
    rc = zakanto_seal_kzsr(pk, plaintext, plaintext_len, sealed, kzsr_cap, &sealed_len);
    if (!check_status("zakanto_seal_kzsr", rc, ZAKANTO_OK)) {
        free(sealed);
        free(opened);
        return false;
    }
    if (sealed_len != kzsr_cap) {
        fprintf(stderr, "[FAIL] KZSR sealed length: expected %zu, got %zu\n", kzsr_cap, sealed_len);
        free(sealed);
        free(opened);
        return false;
    }

    size_t opened_len = 0;
    rc = zakanto_unseal_kzsr(sk, sealed, sealed_len, opened, plaintext_len, &opened_len);
    if (!check_status("zakanto_unseal_kzsr", rc, ZAKANTO_OK)) {
        free(sealed);
        free(opened);
        return false;
    }
    if (opened_len != plaintext_len || memcmp(opened, plaintext, plaintext_len) != 0) {
        fprintf(stderr, "[FAIL] KZSR roundtrip plaintext mismatch\n");
        free(sealed);
        free(opened);
        return false;
    }

    sealed[10] ^= 0x01;
    rc = zakanto_unseal_kzsr(sk, sealed, sealed_len, opened, plaintext_len, &opened_len);
    if (!check_status("zakanto_unseal_kzsr(tamper)", rc, ZAKANTO_AUTH_FAILED)) {
        free(sealed);
        free(opened);
        return false;
    }
    free(sealed);
    sealed = NULL;

    const uint8_t pass[] = "correct horse battery staple";
    const size_t kzsp_cap = ZAKANTO_KZSP_HEADER_LEN + plaintext_len + ZAKANTO_AEAD_TAG_LEN;
    sealed = (uint8_t *)malloc(kzsp_cap);
    if (!sealed) {
        free(opened);
        return false;
    }

    sealed_len = 0;
    rc = zakanto_seal_kzsp(pass, sizeof(pass) - 1, plaintext, plaintext_len,
                           sealed, kzsp_cap, &sealed_len);
    if (!check_status("zakanto_seal_kzsp", rc, ZAKANTO_OK)) {
        free(sealed);
        free(opened);
        return false;
    }
    if (sealed_len != kzsp_cap) {
        fprintf(stderr, "[FAIL] KZSP sealed length: expected %zu, got %zu\n", kzsp_cap, sealed_len);
        free(sealed);
        free(opened);
        return false;
    }

    opened_len = 0;
    rc = zakanto_unseal_kzsp(pass, sizeof(pass) - 1, sealed, sealed_len,
                             opened, plaintext_len, &opened_len);
    if (!check_status("zakanto_unseal_kzsp", rc, ZAKANTO_OK)) {
        free(sealed);
        free(opened);
        return false;
    }
    if (opened_len != plaintext_len || memcmp(opened, plaintext, plaintext_len) != 0) {
        fprintf(stderr, "[FAIL] KZSP roundtrip plaintext mismatch\n");
        free(sealed);
        free(opened);
        return false;
    }

    sealed[10] ^= 0x01;
    rc = zakanto_unseal_kzsp(pass, sizeof(pass) - 1, sealed, sealed_len,
                             opened, plaintext_len, &opened_len);
    if (!check_status("zakanto_unseal_kzsp(tamper)", rc, ZAKANTO_AUTH_FAILED)) {
        free(sealed);
        free(opened);
        return false;
    }

    const uint8_t wrong[] = "wrong passphrase";
    rc = zakanto_unseal_kzsp(wrong, sizeof(wrong) - 1, sealed, sealed_len,
                             opened, plaintext_len, &opened_len);
    free(sealed);
    free(opened);
    if (!check_status("zakanto_unseal_kzsp(wrong passphrase)", rc, ZAKANTO_AUTH_FAILED)) {
        return false;
    }

    printf("[OK] encrypter KZSR + KZSP roundtrip + tamper-reject passed\n");
    return true;
}
#endif

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "--compare") == 0) {
        return run_compare_mode(argv[2], argv[3]);
    }

    if (argc >= 4 && strcmp(argv[1], "--bench") == 0) {
        uint8_t *token = NULL;
        uint8_t *pubkey = NULL;
        size_t token_len = 0;
        size_t pubkey_len = 0;
        if (!read_file_bytes(argv[2], &token, &token_len)) {
            fprintf(stderr, "[FAIL] could not open token: %s\n", argv[2]);
            return 1;
        }
        if (!read_file_bytes(argv[3], &pubkey, &pubkey_len)) {
            fprintf(stderr, "[FAIL] could not open pubkey: %s\n", argv[3]);
            free(token);
            return 1;
        }
        zakanto_run_ffi_benchmarks(token, token_len, pubkey, pubkey_len);
        free(token);
        free(pubkey);
        return 0;
    }

    ZakantoSignals sig;
    memset(&sig, 0, sizeof(sig));
    int rc = zakanto_collect_signals(1700000000ULL, 1750000000ULL,
                                     0x1122334455667788ULL, 90, 1, 0x4242, &sig);
    if (!check_status("zakanto_collect_signals", rc, ZAKANTO_OK)) {
        return 1;
    }

    const char *salt = "kinetib.prod";
    uint8_t key_a[32] = {0};
    uint8_t key_b[32] = {0};

    rc = zakanto_derive_key(&sig, (const uint8_t *)salt, strlen(salt),
                            NULL, 0, key_a, sizeof(key_a));
    if (!check_status("zakanto_derive_key(a)", rc, ZAKANTO_OK)) {
        return 1;
    }
    rc = zakanto_derive_key(&sig, (const uint8_t *)salt, strlen(salt),
                            NULL, 0, key_b, sizeof(key_b));
    if (!check_status("zakanto_derive_key(b)", rc, ZAKANTO_OK)) {
        return 1;
    }

    rc = zakanto_verify_key_ct(key_a, key_b, 32);
    if (!check_status("zakanto_verify_key_ct(match)", rc, ZAKANTO_OK)) {
        return 1;
    }

    key_b[15] ^= 0x01;
    rc = zakanto_verify_key_ct(key_a, key_b, 32);
    if (!check_status("zakanto_verify_key_ct(mismatch)", rc, ZAKANTO_MISMATCH)) {
        return 1;
    }

    const uint64_t secret = 0x0FEDCBA987654321ULL;
    uint64_t masked = 0;
    uint64_t restored = 0;
    rc = zakanto_unmask_word(key_a, 32, 9, secret, &masked);
    if (!check_status("mask", rc, ZAKANTO_OK)) {
        return 1;
    }
    rc = zakanto_unmask_word(key_a, 32, 9, masked, &restored);
    if (!check_status("unmask", rc, ZAKANTO_OK)) {
        return 1;
    }
    if (masked == secret || restored != secret) {
        fprintf(stderr, "[FAIL] word mask round-trip failed\n");
        return 1;
    }

    const uint8_t dummy_pk[32] = {0x5A};
    const uint8_t short_token[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint64_t host_now = current_unix_seconds();
    rc = zakanto_verify_kzlc(short_token, sizeof(short_token), dummy_pk,
                             host_now > 0 ? host_now : 1750000000ULL);
    if (!check_status("zakanto_verify_kzlc(short)", rc, ZAKANTO_INVALID_LICENSE)) {
        return 1;
    }

    const ZakantoSealedKey *sealed = zakanto_seal_binary_once(key_a);
    if (!sealed) {
        fprintf(stderr, "[FAIL] zakanto_seal_binary_once returned null\n");
        return 1;
    }

    uint64_t sealed_out = 0;
    rc = zakanto_unmask_sealed_word(1, 0xAABBCCDDEEFF0011ULL, &sealed_out);
    if (rc != ZAKANTO_OK && rc != ZAKANTO_MISMATCH) {
        fprintf(stderr, "[FAIL] zakanto_unmask_sealed_word unexpected rc=%d\n", rc);
        return 1;
    }

#if defined(ZAKANTO_HAS_ENCRYPTER)
    if (!run_encrypter_smoke_test()) {
        return 1;
    }
#else
    printf("[SKIP] encrypter smoke test (build with -DZAKANTO_ENABLE_ENCRYPTER=ON)\n");
#endif

    if (argc >= 3) {
        uint64_t now_unix = host_now > 0 ? host_now : 1750000000ULL;
        if (argc >= 4) {
            char *endp = NULL;
            errno = 0;
            unsigned long long parsed = strtoull(argv[3], &endp, 10);
            if (errno == 0 && endp != argv[3] && *endp == '\0') {
                now_unix = (uint64_t)parsed;
            }
        }
        if (!run_positive_lifecycle_test(argv[1], argv[2], now_unix, salt)) {
            return 1;
        }
    } else {
        printf("[SKIP] positive-path lifecycle test (pass <token.kzlc> <pubkey.bin> [now_unix])\n");
    }

    const char *smoke_dir =
#if defined(_WIN32)
        "C:\\Windows\\Temp\\zakanto_c_smoke";
#else
        "/tmp/zakanto_c_smoke";
#endif
    (void)zakanto_mkdir(smoke_dir);
    rc = zakanto_deactivate(smoke_dir);
    cleanup_dir_best_effort(smoke_dir);
    if (rc != ZAKANTO_OK && rc != ZAKANTO_IO_ERROR) {
        fprintf(stderr, "[FAIL] zakanto_deactivate unexpected rc=%d\n", rc);
        return 1;
    }

    printf("[OK] zakanto_c_consumer ABI smoke checks passed\n");
    return 0;
}
