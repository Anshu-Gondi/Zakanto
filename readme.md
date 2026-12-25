# Zakanto

**Local-first licensing, cryptographic token verification, and hardware-binding SDK.**

Zakanto is a native, zero-telemetry licensing engine. It binds a signed
`KZLC` license token to a machine via keyed computation, verifies the token's
Ed25519 signature, and unmasks runtime constants from the derived key. No
network, no phone-home, no runtime.

The repository carries two editions side by side:

- **`zakanto-native/`** — the **NO RUST** edition (Zig 0.17.1 core, C23 header,
  C / C++23 / C++17 / Rust consumers). This is the edition that is being matured.
- **`src/` + `zig_core/`** — the legacy **Rust** edition (v0.2.0 / v0.2.1). It
  is kept intact and working while `zakanto-native/` is brought to feature
  parity.

---

## 1. Overview & Architecture

Zakanto's wire format is a fixed **103-byte `KZLC` token**:

| Field | Offset | Size | Encoding |
|---|---|---|---|
| `magic` | 0 | 4 | ASCII `KZLC` |
| `version` | 4 | 1 | `0x01` |
| `license_id` | 5 | 16 | raw 16 bytes |
| `tier` | 21 | 1 | `u8` |
| `max_devices` | 22 | 1 | `u8` (`0` is invalid) |
| `issued_unix` | 23 | 8 | LE `u64` |
| `expires_unix` | 31 | 8 | LE `u64` (`0` = perpetual) |
| `signature` | 39 | 64 | Ed25519 over bytes `0..39` |

`PAYLOAD_LEN = 39`, `SIGNATURE_LEN = 64`, `TOKEN_LEN = 103`. The signature is
`verifyStrict` (cofactorless) — matching `ed25519-dalek::verify_strict` in the
Rust edition. The Zig edition's `KZLC` encode/decode/sign/verify is **byte-identical**
to the Rust edition: the same seed + same payload produces the same 103-byte token.

**The C ABI is the single stable boundary.** Every consumer — C, C++23, C++17,
and Rust — calls the same `extern "C"` symbols declared in `zakanto-native/include/zakanto.h`
and exported from `libzakanto.a` / `libzakanto.so`. The C ABI is a **superset** of
the legacy v0.2.0 ABI (status codes 0–4 unchanged; 5–11 added for license and
encrypter errors). Existing v0.2.0 consumers link and run unchanged.

Architecture at a glance:

```text
                     ┌──────────────────────────────────────────────┐
                     │              zakanto-native/ (Zig 0.17.1)    │
                     │  types.zig   crypto.zig   signals.zig        │
                     │  seal.zig    enrollment.zig  license.zig     │
                     │  encrypter.zig  encrypter_api.zig            │
                     │  c_api.zig   ──►  libzakanto.a / .so         │
                     │  main.zig    ──►  zakanto-native CLI         │
                     └───────────────┬──────────────────────────────┘
                                     │ extern "C" (include/zakanto.h)
              ┌──────────────────────┼──────────────────────┐
              ▼                      ▼                      ▼
        C consumers            C++23 / C++17 consumers    Rust consumer
        (consumers/c)          (consumers/cpp23)          (consumers/rust)
```

**Local-first, zero-telemetry.** Zakanto performs no network I/O. The only
filesystem state is `first_run.bin` (install anchor + clock monotonicity),
`coded_key.bin` (the enrolled 32-byte device key), and `license.bin` (the signed
`KZLC` token). All paths are caller-supplied (`state_dir` in the C ABI).

---

## 2. Licensing & Policy Roadmap (Apache-2.0 → GPLv3 + Commercial)

### Apache-2.0 — v0.2.1 and all lower versions (final)

**Zakanto v0.2.1 and all earlier versions are licensed under Apache-2.0**
(see the `LICENSE` file at the `v0.2.1` tag). This is **final and does not
change** — every release tagged `v0.2.1` or lower remains available under
Apache-2.0 terms, including the rights to use, modify, and redistribute that
version under Apache-2.0.

### GPLv3 + Commercial — v0.3.0 and above

Versions **strictly above v0.2.1** — starting with `v0.3.0` — are
**dual-licensed** across the entire repository (`zakanto-native/`, language
consumers/wrappers, and compatibility shims):

- **GPLv3** (see `LICENSE`) for open-source / copyleft use. If you distribute
  Zakanto v0.3.0+ (or a derivative), the GPLv3 obligations apply.
- **Commercial License** (see `COMMERCIAL-LICENSE.md`) for proprietary /
  closed-source embedding, private builds, and enterprise support. A commercial
  license removes the GPLv3 copyleft obligations.

### Version pinning

- **To stay on Apache-2.0:** pin to a `v0.2.1` or earlier tag. That version's
  Apache-2.0 grant is perpetual for that release.
- **To use v0.3.0+:** the GPLv3 + Commercial terms apply.

### Policy Details

- **Grandfathering.** `v0.2.1` and earlier releases remain Apache-2.0 — the
  relicensing does not retroactively change those versions' terms. The version
  you depend on today is the version whose license you keep.
- **Contributor clarity.** Contributions merged **after** the `v0.3.0`
  relicensing date are accepted under the dual-license terms. Contributors
  retain copyright and grant the project permission to distribute their
  contributions under both GPLv3 and the Commercial License (via a CLA to be
  published before external PRs are merged into commercial builds).
- **Commercial tier definitions.** Commercial tiers are defined by (a) support
  level (community / SLA-backed), (b) private-build entitlement, and (c) custom
  language-binding entitlements. Concrete tier names and pricing are available
  on request — see `COMMERCIAL-LICENSE.md`.
- **Notice / attribution for `KZLC` wire-format consumers.** Any implementation
  that produces or consumes the 103-byte `KZLC` wire format (including
  third-party signers or verifiers) must preserve the wire format's magic,
  version, and field layout and must retain the project's attribution notice.
  The wire format itself is documented above and is not encumbered beyond the
  license that applies to the implementation.

> **Non-legal-advice disclaimer.** This section is a policy overview, not legal
> advice. Have counsel review any executed Commercial License or CLA before
> relying on it for commercial distribution.

---

## 3. What We Have Built So Far (v0.2.0 → v0.3.0)

### Wire format parity (Rust ↔ Zig)

- Byte-identical 103-byte `KZLC` encode / decode / Ed25519 `verifyStrict` between
  the Rust edition (`src/license.rs`) and the Zig edition (`zakanto-native/src/license.zig`).
- `comptime` guards in `zakanto-native/src/crypto.zig` pin the domain strings
  `DOMAIN_DERIVE = "kinetib.zakanto.v3"` (20 bytes) and
  `DOMAIN_UNMASK = "kinetib.zakanto.unmask.v1"` (25 bytes) — a change to either
  fails the build, because it would break every derived key.
- `comptime` guards in `zakanto-native/src/license.zig` pin the `LicensePayload`
  layout (`extern struct`, size 40, field offsets 1/17/18/24/32) and the
  `PAYLOAD_LEN` / `SIGNATURE_LEN` / `TOKEN_LEN` constants.

### C ABI lifecycle

- `zakanto_verify_kzlc` / `zakanto_inspect_kzlc` — token verification and field
  extraction.
- `zakanto_activate_license` / `zakanto_verify_startup` /
  `zakanto_recover_binding` / `zakanto_deactivate` — the machine-binding
  lifecycle (writes `license.bin`, enrolls `coded_key.bin`, verifies on startup,
  recovers from a tampered binding, deactivates).
- `zakanto_seal_binary_once` / `zakanto_unmask_sealed_word` — 3-state atomic
  sealed-key initialization (`0 → 1 → 2` with acquire/release ordering) and
  runtime word unmasking. `seal_binary_once` is **first-write-wins** — a second
  call returns the stored key without overwriting it (matching Rust's
  `OnceLock::get_or_init`).
- `zakanto_generate_x25519_keypair`, `zakanto_seal_kzsr`, `zakanto_unseal_kzsr`,
  `zakanto_seal_kzsp`, `zakanto_unseal_kzsp` — the opt-in AEAD encrypter layer
  (`-Denable-encrypter=true`). When the feature is off, the five symbols are
  absent from the library and the C++ consumer compiles the encrypter calls out.

### Runtime & threading

- **Thread-safe lazy `std.Io.Threaded` init** in `zakanto-native/src/signals.zig`
  (`ensureIo()`): a 3-state atomic (`0 = uninit, 1 = initializing, 2 = ready`)
  that lazily creates a process-lifetime `std.Io.Threaded` for non-Zig host
  threads. Without it, C ABI calls from a C++ `main` return `IoUnavailable`
  (status 3) because no Zig startup ran.
- **Real-time clock synchronization** in the C++ consumer (`std::chrono` in
  `consumers/cpp23/main.cpp`) — `now_unix` is passed through the C ABI so the
  lifecycle does not trip `ClockRollback` (status 8) against the persisted
  `first_run.bin` state.
- **libc linkage** (`.link_libc = true` in `build.zig`, `-lc` in the consumer
  CMake) so `std.Thread.spawn` (used by Argon2id's parallel lanes) takes the
  pthread-backed path instead of Zig's direct-syscall TLS path, which panics
  from a static library linked into a C++ executable.

### Verified builds and smoke tests

- `zig build` / `zig build -Denable-encrypter=true` — static and shared libraries,
  the `zakanto-native` CLI, and the `build_seal.zig` generation.
- `zig build test -Doptimize=ReleaseFast` — 30 tests: 29 pass, 1 pending (the
  `c_api` lifecycle test; see §4).
- C consumer verified across C99 / C11 / C23 compatibility targets, C++23 consumer
  against `libzakanto.a` (shared and static targets) + C++17 compat target, and
  Rust consumer (`zakanto-rust-consumer`, with `encrypter` feature).
- `--compare` mode: `BYTE-IDENTICAL (103 bytes)` against the Zig-signed token.

### Not yet done

- The **six `license.rs` lifecycle tests** (tamper → `KeyMismatch`, forged
  signature → `InvalidSignature`, expired → `ExpiredLicense`, malformed payload
  → `InvalidLicense`, clock rollback → `ClockRollback`, missing file →
  `InvalidLicense`) are not yet ported to `zakanto-native/src/license.zig`. The
  C++ consumer covers the positive path.
- The `c_api` in-process lifecycle test (`c_api.zig`) currently fails with
  `ClockRollback` (status 8) because `collectSignalsFile` advances `first_run.bin`
  with the real clock (`nowUnixSecs()`), not the test's fixed `now_unix`.
- **Legacy Rust reduction.** Once `zakanto-native/` reaches feature parity, the
  legacy Rust edition (`src/` + `zig_core/`) is intended to be reduced to a
  thin compatibility layer — the same way the C++ consumer is a thin wrapper
  over the C ABI. This reduces the maintenance burden on the commercial-license
  and open-source consumers. The Rust reduction is **planned, not started**;
  the legacy code stays intact and working until then.

---

## 4. Benchmarks (Literal Only)

All numbers below are **verbatim** from the terminal / test logs. Anything not
measured is marked `[PENDING — paste exact terminal output]`.

### Zig core (`runBenchmarks`, `zig build test -Doptimize=ReleaseFast`)

| Iterations | `derive` (µs/op) | `verify_ct` (µs/op) | `unmask` (µs/op) |
|---|---|---|---|
| 50,000 | 0.226 | 0.000 | 0.285 |
| 150,000 | 0.214 | 0.000 | 0.290 |
| 200,000 | 0.210 | 0.000 | 0.280 |

### C consumer — FFI end-to-end (`consumers/c`, GCC 15.2.0, `--bench <token.kzlc> <pubkey.bin>`)

| Op | n | p50 (ns) | p90 (ns) | p99 (ns) | p99.9 (ns) | max (ns) |
|---|---|---|---|---|---|---|
| `zakanto_derive_key` | 100,000 | 151 | 226 | 330 | 369 | 53,880 |
| `zakanto_verify_key_ct` | — | — | — | — | — | throughput = 1.593 ns/op |
| `zakanto_unmask_word` | 100,000 | 296 | 308 | 343 | 493 | 43,734 |
| `zakanto_verify_kzlc(valid)` | 1,000 | 48,959 | 50,673 | 77,854 | 138,461 | 295,310 |
| `zakanto_verify_kzlc(bad-magic)` | 100,000 | 22 | 26 | 28 | 29 | 23,624 |
| `zakanto_seal_binary_once(first)` | 1 | 438 | 438 | 438 | 438 | 438 |
| `zakanto_seal_binary_once(repeat)` | 100,000 | 19 | 20 | 24 | 63 | 175,341 |
| `zakanto_unmask_sealed_word` | 100,000 | 297 | 307 | 322 | 448 | 49,790 |
| `zakanto_seal_kzsr` | 1,000 | 74,263 | 80,153 | 105,354 | 187,339 | 555,161 |
| `zakanto_unseal_kzsr` | 1,000 | 37,397 | 37,601 | 51,591 | 96,842 | 506,612 |
| `zakanto_seal_kzsp` | 5 | 35,646,389 | 36,878,480 | 36,878,480 | 36,878,480 | 57,403,141 |
| `zakanto_unseal_kzsp` | 5 | 37,698,919 | 42,049,161 | 42,049,161 | 42,049,161 | 42,775,443 |

### C++23 consumer — FFI end-to-end (`--bench <token.kzlc> <pubkey.bin>`)

| Op | n | p50 (ns) | p90 (ns) | p99 (ns) | p99.9 (ns) | max (ns) |
|---|---|---|---|---|---|---|
| `zakanto_derive_key` | 100,000 | 154 | 168 | 196 | 298 | 35,053 |
| `zakanto_verify_key_ct` | 1,000,000 | 25 | 26 | 29 | 34 | 29,118 |
| `zakanto_unmask_word` | 100,000 | 305 | 317 | 333 | 448 | 89,580 |
| `zakanto_verify_kzlc` (valid) | 1,000 | 87,105 | 92,702 | 134,435 | 159,659 | 176,536 |
| `zakanto_verify_kzlc` (bad magic) | 100,000 | 29 | 30 | 35 | 45 | 38,991 |
| `zakanto_seal_binary_once` (first) | 1 | 475 | 475 | 475 | 475 | 475 |
| `zakanto_seal_binary_once` (repeat) | 100,000 | 20 | 21 | 25 | 28 | 35,839 |
| `zakanto_unmask_sealed_word` | 100,000 | 302 | 312 | 330 | 447 | 149,193 |
| `zakanto_seal_kzsr` | 1,000 | 121,635 | 129,049 | 182,516 | 1,750,935 | 1,973,462 |
| `zakanto_unseal_kzsr` | 1,000 | 60,885 | 67,328 | 120,915 | 242,757 | 532,071 |
| `zakanto_seal_kzsp` | 5 | 58,450,451 | 58,745,353 | 58,745,353 | 58,745,353 | 77,381,125 |
| `zakanto_unseal_kzsp` | 5 | 57,409,031 | 57,842,348 | 57,842,348 | 57,842,348 | 58,606,929 |

### Rust consumer — FFI end-to-end (`consumers/rust`, `zakanto-rust-consumer --bench <token.kzlc> <pubkey.bin>`)

| Op | n | p50 (ns) | p90 (ns) | p99 (ns) | p99.9 (ns) | max (ns) |
|---|---|---|---|---|---|---|
| `zakanto_derive_key` | 100,000 | 154 | 244 | 273 | 348 | 28,425 |
| `zakanto_verify_key_ct` | — | — | — | — | — | throughput = 1.382 ns/op |
| `zakanto_unmask_word` | 100,000 | 298 | 310 | 350 | 419 | 55,257 |
| `zakanto_verify_kzlc(valid)` | 1,000 | 57,907 | 59,407 | 78,905 | 135,121 | 479,655 |
| `zakanto_verify_kzlc(bad-magic)` | 100,000 | 19 | 20 | 23 | 53 | 1,598,194 |
| `zakanto_seal_binary_once(first)` | 1 | 498 | 498 | 498 | 498 | 498 |
| `zakanto_seal_binary_once(repeat)` | 100,000 | 18 | 19 | 23 | 30 | 7,710 |
| `zakanto_unmask_sealed_word` | 100,000 | 301 | 317 | 339 | 472 | 761,627 |
| `zakanto_seal_kzsr` | 1,000 | 74,024 | 79,011 | 110,731 | 432,116 | 664,479 |
| `zakanto_unseal_kzsr` | 1,000 | 37,595 | 39,367 | 73,792 | 164,012 | 506,591 |
| `zakanto_seal_kzsp` | 5 | 44,975,008 | 49,397,696 | 49,397,696 | 49,397,696 | 82,836,548 |
| `zakanto_unseal_kzsp` | 5 | 43,340,525 | 43,787,555 | 43,787,555 | 43,787,555 | 46,340,625 |

> Measured on WSL2 (Windows host). The `verify_kzlc(valid)` p50 of 87 µs (C++23)
> vs 49–58 µs (C / Rust) reflects host/run variance on WSL2. The `verify_key_ct`
> figures for C (1.593 ns/op) and Rust (1.382 ns/op) are batch throughput
> measurements; the C++23 table reflects the earlier `steady_clock` log.

---

## 5. Build & Verification Commands

### Prerequisites

- **Zig 0.17.1** (`zig version` → `0.17.1`).
- **Rust** (Cargo) — for `zakanto-native/consumers/rust` and the legacy edition (`src/`, `zig_core/`).
- **CMake ≥ 3.20** and a C++23-capable compiler (GCC 15 or Clang 21) for the
  C / C++ consumers.
- Linux x86-64 is the primary verified target (WSL2).

### Zig native edition

```bash
cd zakanto-native

# Static + shared libs + CLI (encrypter OFF)
zig build

# With the KZSP/KZSR AEAD encrypter
zig build -Denable-encrypter=true

# Unit tests (30 total)
zig build test

# ReleaseFast (benchmark numbers, release codegen)
zig build test -Doptimize=ReleaseFast

# Verify the 5 encrypter symbols are exported when the feature is on
zig build -Denable-encrypter=true
nm -g zig-out/lib/libzakanto.a | grep -E 'zakanto_(generate_x25519|seal_kzsr|unseal_kzsr|seal_kzsp|unseal_kzsp)'

# Verify the symbols are absent when the feature is off
zig build
nm -g zig-out/lib/libzakanto.a | grep -E 'zakanto_(generate_x25519|seal_kzsr|unseal_kzsr|seal_kzsp|unseal_kzsp)' || echo "CLEAN"
```

### C, C++23 / C++17, and Rust consumers

```bash
cd zakanto-native

# C consumer + C99/C11/C23 compat checks
cmake -S consumers/c -B build/c-bench -G Ninja \
  -DZAKANTO_BUILD_ZIG_LIB=OFF \
  -DZAKANTO_ENABLE_ENCRYPTER=ON \
  -DZAKANTO_CHECK_C99=ON \
  -DZAKANTO_CHECK_C11=ON \
  -DZAKANTO_CHECK_C23=ON \
  -DZAKANTO_STRICT_WARNINGS=ON
cmake --build build/c-bench --target zakanto_c_consumer

# C++23 consumer, encrypter OFF (default)
rm -rf build/cpp23-default
cmake -S consumers/cpp23 -B build/cpp23-default -DZAKANTO_ENABLE_ENCRYPTER=OFF
cmake --build build/cpp23-default --target zakanto_cpp23_consumer
./build/cpp23-default/zakanto_cpp23_consumer

# C++23 consumer, encrypter ON
rm -rf build/cpp23-enc
cmake -S consumers/cpp23 -B build/cpp23-enc -DZAKANTO_ENABLE_ENCRYPTER=ON
cmake --build build/cpp23-enc --target zakanto_cpp23_consumer
./build/cpp23-enc/zakanto_cpp23_consumer

# C++17 header/ABI compatibility compile check
rm -rf build/cpp23-c17
cmake -S consumers/cpp23 -B build/cpp23-c17 -DZAKANTO_CHECK_CPP17=ON
cmake --build build/cpp23-c17 --target zakanto_cpp23_consumer zakanto_cpp17_compat

# Shared-library consumer
rm -rf build/cpp23-shared
cmake -S consumers/cpp23 -B build/cpp23-shared -DZAKANTO_SHARED=ON
cmake --build build/cpp23-shared --target zakanto_cpp23_consumer
LD_LIBRARY_PATH=zig-out/lib ./build/cpp23-shared/zakanto_cpp23_consumer

# Rust consumer (with encrypter feature)
cargo build --release --manifest-path consumers/rust/Cargo.toml --features encrypter
```

### Cross-check — Zig-only token signing

The Zig CLI (`zakanto-native`) is the sole signer. The Rust edition
(`cargo run --bin zakanto-keygen`) is **not** required for this check — the
`KZLC` token format is identical between the editions, so the Zig-signed token
is the canonical artifact.

```bash
cd zakanto-native

# 1. Generate an Ed25519 keypair with the Zig CLI
./zig-out/bin/zakanto-native keygen --sk /tmp/sk.bin --pk /tmp/pk.bin

# 2. Sign a KZLC token with the Zig CLI
./zig-out/bin/zakanto-native sign \
  --sk /tmp/sk.bin --out /tmp/zig_lic.bin \
  --id kinetib-lic-0001 --tier 1 --max-devices 2 \
  --issued 1700000000 --expires 0

# 3. Sign the same payload again — Ed25519 is deterministic, so the
#    second token must be byte-identical to the first
./zig-out/bin/zakanto-native sign \
  --sk /tmp/sk.bin --out /tmp/zig_lic_2.bin \
  --id kinetib-lic-0001 --tier 1 --max-devices 2 \
  --issued 1700000000 --expires 0

# 4. Byte-identical check — the two Zig-signed tokens must match
cmp /tmp/zig_lic.bin /tmp/zig_lic_2.bin && echo "BYTE-IDENTICAL" || echo "DIFF"

# 5. Inspect the token
./zig-out/bin/zakanto-native inspect \
  --pk /tmp/pk.bin --token /tmp/zig_lic.bin --at 1750000000
```

The `--compare` mode in the C++ consumer compares **two token files** — it does
not care which edition produced them. To use it with Zig-signed tokens:

```bash
./build/cpp23-enc/zakanto_cpp23_consumer --compare /tmp/zig_lic.bin /tmp/zig_lic_2.bin
```

That prints `[OK] BYTE-IDENTICAL (103 bytes)` — confirming the Zig CLI produces
the same 103-byte token on repeated runs. If you have a **pre-existing** token
from a fixture (e.g. a `KZLC` token signed by a release pipeline, or a token
from an earlier release), compare it against the Zig-signed token the same way:

```bash
./build/cpp23-enc/zakanto_cpp23_consumer --compare /path/to/fixture_lic.bin /tmp/zig_lic.bin
```

### `--compare`, lifecycle, and bench runs

```bash
# C consumer FFI bench
./build/c-bench/zakanto_c_consumer --bench /tmp/zig_lic.bin /tmp/pk.bin | tee /tmp/c-bench.txt

# Rust consumer FFI bench
./consumers/rust/target/release/zakanto-rust-consumer --bench /tmp/zig_lic.bin /tmp/pk.bin | tee /tmp/rust-consumer-bench.txt

# C++23 byte-identical check, lifecycle, and bench
./build/cpp23-enc/zakanto_cpp23_consumer --compare /tmp/zig_lic.bin /tmp/zig_lic_2.bin
./build/cpp23-enc/zakanto_cpp23_consumer /tmp/zig_lic.bin /tmp/pk.bin 1750000000
./build/cpp23-enc/zakanto_cpp23_consumer --bench /tmp/zig_lic.bin /tmp/pk.bin
```

### Legacy Rust edition

```bash
cargo build --release
cargo nextest run --release --nocapture
cd zig_core && zig build test -Doptimize=ReleaseFast --summary all
```

---

## Directory Structure

```text
Zakanto/
├── Cargo.toml, Cargo.lock, build.rs     # Legacy Rust edition (v0.2.0 / v0.2.1)
├── include/zakanto.h                    # Legacy v0.2.0 C ABI header
├── src/                                 # Legacy Rust edition
│   ├── lib.rs, ffi.rs, signals.rs
│   ├── enrollment.rs, license.rs, seal.rs, error.rs
│   └── bin/zakanto-keygen.rs
├── zig_core/                            # Legacy Zig core (Rust-edition dependency)
│   ├── build.zig, build.zig.zon
│   └── src/{lib,crypto,signals,types}.zig
├── zakanto-native/                      # v0.3.0 NO RUST edition (active)
│   ├── build.zig, build.zig.zon
│   ├── include/zakanto.h                # C23 header (superset of legacy)
│   ├── bench-results.txt
│   ├── consumers/
│   │   ├── c/                           # C99/C11/C23 consumer + bench
│   │   ├── cpp23/                       # C++23 / C++17 consumer + bench
│   │   └── rust/                        # Rust consumer + bench
│   └── src/
│       ├── types.zig, crypto.zig, signals.zig
│       ├── seal.zig, enrollment.zig, license.zig
│       ├── encrypter.zig, encrypter_api.zig
│       ├── c_api.zig, lib.zig, main.zig
└── .github/workflows/{ci,release}.yml
```

---

## License

**Zakanto v0.2.1 and all lower versions: Apache-2.0** (see `LICENSE` and
`zakanto-native/LICENSE`) — final, does not change.

**Zakanto v0.3.0 and above: GPLv3 + Commercial dual license** — see §2 for the
roadmap and the version-pinning rules.
