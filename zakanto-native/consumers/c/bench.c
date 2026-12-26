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

#define BENCH_CAP 100000u

static uint64_t now_ns(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static uint64_t now_unix_sec(void) {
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

typedef struct {
    uint64_t *ns;
    size_t len;
    size_t cap;
} LatencySamples;

static int samples_init(LatencySamples *s, size_t cap) {
    s->ns = (uint64_t *)malloc(cap * sizeof(uint64_t));
    if (!s->ns) {
        return -1;
    }
    s->len = 0;
    s->cap = cap;
    return 0;
}

static void samples_free(LatencySamples *s) {
    free(s->ns);
    s->ns = NULL;
    s->len = 0;
    s->cap = 0;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void samples_finalize(LatencySamples *s) {
    if (s->len > 1) {
        qsort(s->ns, s->len, sizeof(uint64_t), cmp_u64);
    }
}

static uint64_t samples_percentile(const LatencySamples *s, double p) {
    if (s->len == 0) {
        return 0;
    }
    size_t idx = (size_t)(((double)(s->len - 1) * p) / 100.0);
    if (idx >= s->len) {
        idx = s->len - 1;
    }
    return s->ns[idx];
}

static void samples_report(const LatencySamples *s, const char *label) {
    if (s->len == 0) {
        return;
    }
    printf("  %-32s n=%7zu  p50=%9llu ns  p90=%9llu ns  p99=%9llu ns  p99.9=%9llu ns  max=%9llu ns\n",
           label,
           s->len,
           (unsigned long long)samples_percentile(s, 50.0),
           (unsigned long long)samples_percentile(s, 90.0),
           (unsigned long long)samples_percentile(s, 99.0),
           (unsigned long long)samples_percentile(s, 99.9),
           (unsigned long long)s->ns[s->len - 1]);
}

void zakanto_run_ffi_benchmarks(const uint8_t *token, size_t token_len,
                                const uint8_t *pubkey, size_t pubkey_len) {
    uint64_t now_real = now_unix_sec();

    ZakantoSignals sig;
    memset(&sig, 0, sizeof(sig));
    (void)zakanto_collect_signals(1700000000ULL, 1750000000ULL,
                                  0x1122334455667788ULL, 90, 1, 0x4242, &sig);

    const char *salt = "kinetib.prod";
    uint8_t key_a[32] = {0};
    uint8_t key_b[32] = {0};
    (void)zakanto_derive_key(&sig, (const uint8_t *)salt, strlen(salt),
                             NULL, 0, key_a, sizeof(key_a));
    memcpy(key_b, key_a, sizeof(key_a));

    LatencySamples s;
    if (samples_init(&s, BENCH_CAP) == 0) {
        for (size_t i = 0; i < 100000; ++i) {
            uint64_t t0 = now_ns();
            (void)zakanto_derive_key(&sig, (const uint8_t *)salt, strlen(salt),
                                     NULL, 0, key_a, sizeof(key_a));
            s.ns[s.len++] = now_ns() - t0;
        }
        samples_finalize(&s);
        samples_report(&s, "zakanto_derive_key");
        samples_free(&s);
    }

    {
        uint64_t t0 = now_ns();
        for (size_t i = 0; i < 1000000; ++i) {
            (void)zakanto_verify_key_ct(key_a, key_b, 32);
        }
        double ns_per_op = (double)(now_ns() - t0) / 1000000.0;
        printf("  %-32s throughput = %.3f ns/op\n", "zakanto_verify_key_ct", ns_per_op);
    }

    if (samples_init(&s, BENCH_CAP) == 0) {
        uint64_t out = 0;
        for (size_t i = 0; i < 100000; ++i) {
            uint64_t t0 = now_ns();
            (void)zakanto_unmask_word(key_a, 32, 9, 0x0FEDCBA987654321ULL, &out);
            s.ns[s.len++] = now_ns() - t0;
        }
        samples_finalize(&s);
        samples_report(&s, "zakanto_unmask_word");
        samples_free(&s);
    }

    if (token && token_len > 0 && pubkey && pubkey_len == 32) {
        if (samples_init(&s, 1000) == 0) {
            for (size_t i = 0; i < 1000; ++i) {
                uint64_t t0 = now_ns();
                (void)zakanto_verify_kzlc(token, token_len, pubkey, now_real);
                s.ns[s.len++] = now_ns() - t0;
            }
            samples_finalize(&s);
            samples_report(&s, "zakanto_verify_kzlc(valid)");
            samples_free(&s);
        }

        uint8_t *bad = (uint8_t *)malloc(token_len);
        if (bad) {
            memcpy(bad, token, token_len);
            bad[0] = (uint8_t)'X';
            if (samples_init(&s, BENCH_CAP) == 0) {
                for (size_t i = 0; i < 100000; ++i) {
                    uint64_t t0 = now_ns();
                    (void)zakanto_verify_kzlc(bad, token_len, pubkey, now_real);
                    s.ns[s.len++] = now_ns() - t0;
                }
                samples_finalize(&s);
                samples_report(&s, "zakanto_verify_kzlc(bad-magic)");
                samples_free(&s);
            }
            free(bad);
        }
    } else {
        printf("  [skip] zakanto_verify_kzlc — pass <token.kzlc> <pubkey.bin>\n");
    }

    if (samples_init(&s, 1) == 0) {
        uint64_t t0 = now_ns();
        (void)zakanto_seal_binary_once(key_a);
        s.ns[s.len++] = now_ns() - t0;
        samples_finalize(&s);
        samples_report(&s, "zakanto_seal_binary_once(first)");
        samples_free(&s);
    }

    if (samples_init(&s, BENCH_CAP) == 0) {
        for (size_t i = 0; i < 100000; ++i) {
            uint64_t t0 = now_ns();
            (void)zakanto_seal_binary_once(key_a);
            s.ns[s.len++] = now_ns() - t0;
        }
        samples_finalize(&s);
        samples_report(&s, "zakanto_seal_binary_once(repeat)");
        samples_free(&s);
    }

    if (samples_init(&s, BENCH_CAP) == 0) {
        uint64_t out = 0;
        for (size_t i = 0; i < 100000; ++i) {
            uint64_t t0 = now_ns();
            (void)zakanto_unmask_sealed_word(1, 0xAABBCCDDEEFF0011ULL, &out);
            s.ns[s.len++] = now_ns() - t0;
        }
        samples_finalize(&s);
        samples_report(&s, "zakanto_unmask_sealed_word");
        samples_free(&s);
    }

#if defined(ZAKANTO_HAS_ENCRYPTER)
    {
        uint8_t pk[ZAKANTO_X25519_KEY_LEN] = {0};
        uint8_t sk[ZAKANTO_X25519_KEY_LEN] = {0};
        (void)zakanto_generate_x25519_keypair(pk, sk);

        const uint8_t pt[] = "bench plaintext";
        const size_t pt_len = sizeof(pt) - 1;
        const size_t cap = ZAKANTO_KZSR_HEADER_LEN + pt_len + ZAKANTO_AEAD_TAG_LEN;
        uint8_t *sealed = (uint8_t *)malloc(cap);
        uint8_t *opened = (uint8_t *)malloc(pt_len);
        size_t sealed_len = 0;
        size_t opened_len = 0;

        if (sealed && opened && samples_init(&s, 1000) == 0) {
            for (size_t i = 0; i < 1000; ++i) {
                uint64_t t0 = now_ns();
                (void)zakanto_seal_kzsr(pk, pt, pt_len, sealed, cap, &sealed_len);
                s.ns[s.len++] = now_ns() - t0;
            }
            samples_finalize(&s);
            samples_report(&s, "zakanto_seal_kzsr");
            samples_free(&s);

            (void)zakanto_seal_kzsr(pk, pt, pt_len, sealed, cap, &sealed_len);

            if (samples_init(&s, 1000) == 0) {
                for (size_t i = 0; i < 1000; ++i) {
                    uint64_t t0 = now_ns();
                    (void)zakanto_unseal_kzsr(sk, sealed, sealed_len, opened, pt_len, &opened_len);
                    s.ns[s.len++] = now_ns() - t0;
                }
                samples_finalize(&s);
                samples_report(&s, "zakanto_unseal_kzsr");
                samples_free(&s);
            }
        }
        free(sealed);
        free(opened);
    }

    {
        const uint8_t pass[] = "bench passphrase";
        const uint8_t pt[] = "bench plaintext";
        const size_t pt_len = sizeof(pt) - 1;
        const size_t cap = ZAKANTO_KZSP_HEADER_LEN + pt_len + ZAKANTO_AEAD_TAG_LEN;
        uint8_t *sealed = (uint8_t *)malloc(cap);
        uint8_t *opened = (uint8_t *)malloc(pt_len);
        size_t sealed_len = 0;
        size_t opened_len = 0;

        if (sealed && opened && samples_init(&s, 5) == 0) {
            for (size_t i = 0; i < 5; ++i) {
                uint64_t t0 = now_ns();
                (void)zakanto_seal_kzsp(pass, sizeof(pass) - 1, pt, pt_len,
                                      sealed, cap, &sealed_len);
                s.ns[s.len++] = now_ns() - t0;
            }
            samples_finalize(&s);
            samples_report(&s, "zakanto_seal_kzsp");
            samples_free(&s);

            if (samples_init(&s, 5) == 0) {
                for (size_t i = 0; i < 5; ++i) {
                    uint64_t t0 = now_ns();
                    (void)zakanto_unseal_kzsp(pass, sizeof(pass) - 1, sealed, sealed_len,
                                        opened, pt_len, &opened_len);
                    s.ns[s.len++] = now_ns() - t0;
                }
                samples_finalize(&s);
                samples_report(&s, "zakanto_unseal_kzsp");
                samples_free(&s);
            }
        }
        free(sealed);
        free(opened);
    }
#endif
}
