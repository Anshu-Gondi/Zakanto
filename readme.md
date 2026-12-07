# `Zakanto`

**High-performance, offline-first device fingerprinting, cryptographic key derivation, and runtime integrity gating SDK & CLI.**

Originally engineered as the core integrity and hardware-binding engine inside **Kinetib**, `Zakanto` is extracted as a standalone, zero-bloat SDK and operator CLI for businesses shipping local-first applications, native software, games, and edge/on-premise tools.

It binds application execution and runtime parameters to a target machine using a zero-allocation **Zig 0.17.1** cryptographic/SIMD core paired with a safe **Rust** OS-abstraction, license recovery, and C-ABI FFI layer. Designed for deterministic native execution, it operates within a strict **< 1 MB memory footprint** and executes hot-path cryptographic operations in **sub-microsecond (< 1 µs) latency** natively and **~0.5–1.3 µs** across Python `ctypes` FFI.

---

## Integration & Enterprise Delivery Model

`Zakanto` is built around a clean, dependency-free native boundary so your core protection stays decoupled from heavy runtime wrappers:

- **Standard Native SDK (Rust & C/C++):** Direct Rust crate integration (`rlib`) and stable C-ABI archive (`libzakanto_core.a`) + `include/zakanto.h` (plus shared library `.so` / `.dylib` / `.dll` builds when enabled) for native C, C++, Zig, and Rust codebases.
- **Cross-Language Testing & FFI Verification:** Verified end-to-end across **Rust**, **C (`gcc`)**, **C++ (`g++`, including `zakanto::CacheAlignedKey32` and `zakanto::unmask_runtime_word`)**, and **Python (`ctypes` against `libzakanto_core.so` and `subprocess` against `zakanto-keygen`)**.
- **Standalone Operator CLI (`zakanto-keygen`):** Offline Ed25519 keypair generation (`keygen`), signed license token minting (`sign` with `id`, `tier`, `max_devices`, `issued`, `expires`), and token verification/inspection (`inspect`) for vendors and release pipelines.
- **B2B Private Builds & Custom Language Bridges:** For enterprise teams requiring private customized builds, dedicated domain salts/sealing profiles, or managed bindings into **Python**, **JavaScript/TypeScript**, **Java**, or custom **Rust / C / C++** architectures, private commercial builds and integration agreements are available upon request.

---

## Core Architecture

Rather than relying on a single binary `if (is_valid)` branch that can be trivially patched in a disassembler, `Zakanto` uses **keyed computation (runtime unmasking)**:

1. **OS & Hardware Signal Collection (Rust + Zig):**
- **OS Identifiers:** Collects and normalizes platform-specific machine identifiers (Linux `/etc/machine-id` & DMI UUID, Windows Registry `MachineGuid`, macOS `IOPlatformUUID` / `IOPlatformSerialNumber`, Android `ro.build.fingerprint`).
- **CPU & SIMD Profiling:** Probes logical thread counts, core topology (`ThreadCounts` tracking `dual_thread_cores` and `single_thread_cores` packed into a 64-bit topology word), ISA feature flags (`SSE4.2`, `AVX2`, `AVX-512`, `NEON`, `DOTPROD`, `AES-NI`, plus Apple/ARM `AMX` via `hw.optional.amx_version`, `NEON FP16`, and `SHA512`), and executes an 8-lane `@mulAdd` vector checksum.
- **Install Anchor & Topology-Aware Entropy:** Tracks persistent `first_run_unix_secs` alongside per-run telemetry and mixes `hw_entropy_seed` with rotated hardware/SIMD/feature inputs and packed core-topology counts (`pack64()`) via `SplitMix64`.

2. **Blake3 Key Derivation (Zig):**
- Derives a deterministic, 64-byte cache-aligned 256-bit device key (`AlignedKey32`) using domain-separated **Blake3** (`kinetib.zakanto.v3`) over the normalized OS ID, domain salt, SIMD checksum, CPU features, topology-sensitive entropy seed, and install timestamp.

3. **Constant-Time Verification, Sealing & Runtime Unmasking (Zig + Rust):**
- Verifies enrolled keys via constant-time bitwise XOR accumulation (`zakanto_verify_key_ct`) to eliminate early-exit timing side channels.
- Supports Ed25519 signed license validation, clock-rollback detection, local binding integrity audits, and hardware re-bind recovery workflows (`enrollment.rs`, `license.rs`, `seal.rs`).
- Exposes `zakanto_unmask_word` to derive key-dependent 64-bit runtime constants/gates—if a binary is cloned to an unauthorized machine, derived runtime values corrupt naturally without brittle branch checks.

---

## Directory Structure

```text
Zakanto/
├── Cargo.toml
├── build.rs                      # Cross-target Zig build & bindgen C-ABI generator
├── readme.md
├── .github/
│   └── workflows/
│       └── release.yml           # Pre-release Zig/Rust tests, binary smoke checks, & multi-target release packaging
├── include/
│   └── zakanto.h                 # Stable C ABI header for C, C++, Rust, and FFI consumers
├── src/
│   ├── lib.rs                    # Public SDK surface & re-exports
│   ├── ffi.rs                    # Safe Rust bindings over the Zig C-ABI core
│   ├── signals.rs                # Cross-platform OS hardware/machine ID collectors
│   ├── enrollment.rs             # First-run enrollment, startup verification, & recovery
│   ├── license.rs                # Signed license token parsing & Ed25519 verification
│   ├── seal.rs                   # Runtime sealing & integrity auditing
│   ├── error.rs                  # Structured SDK error types
│   └── bin/
│       └── zakanto-keygen.rs     # Offline keypair & signed license generator CLI
└── zig_core/
    ├── build.zig                 # Zig 0.17.1 static PIC library build configuration
    ├── build.zig.zon             # Zig package manifest (v0.2.0, minimum Zig 0.17.1)
    └── src/
        ├── lib.zig               # C ABI entrypoints (zakanto_*) & benchmark suite
        ├── types.zig               # C-compatible Status, CpuFeatures, ThreadCounts, & Signals structs
        ├── signals.zig             # SIMD vector probe, CPU/AMX feature flags, core topology, & entropy mix
        └── crypto.zig              # Blake3 key derivation, CT verify, & word unmasking

```

---

## Performance & Memory Budget

* **Memory Footprint:** Zero heap allocations on the hot path. Uses 64-byte cache-aligned structures (`AlignedKey32`, `DOMAIN_PAD`) and `std.Io.Threaded` file/directory probes in Zig 0.17.1, staying well below the **1 MB** budget.
* **Native Core Latency (`ReleaseFast` / `--release`):**
* **Key Derivation (`deriveKey32`):** ~0.21 µs/op (measured ~0.207–0.213 µs/op across 50k–200k iterations)
* **Runtime Unmasking (`unmaskWord`):** ~0.28 µs/op (measured ~0.281–0.288 µs/op)
* **Multi-Threaded Rust + FFI Throughput (8 threads, 80,000 ops):** ~0.20 µs/op (16.20 ms total, comfortably under the 5–25 µs target ceiling)


* **Measured Python + `ctypes` Latency (Linux x86_64, pre-allocated buffers):**
* **`zakanto_derive_key`:** ~1.28 µs/op (measured `1277.3 ns/op` / `1.277 us/op`)
* **`zakanto_verify_key_ct`:** ~0.51 µs/op (measured `505.5 ns/op` / `0.505 us/op`)
* **`zakanto_unmask_word`:** ~1.03 µs/op (measured `1027.4 ns/op` / `1.027 us/op`)


* **C & C++ (`gcc` / `g++ -O2` linked against `libzakanto_core.a`):** Verified compiling cleanly with `include/zakanto.h`, passing `ZAKANTO_OK` / `ZAKANTO_MISMATCH` checks, `zakanto::CacheAlignedKey32` layout assertions, and `zakanto::unmask_runtime_word`.

---

## Usage

### Rust Integration (`rlib`)

```rust
use std::path::Path;
use zakanto::{enroll_or_verify_startup, unmask_word};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state_file = Path::new("./data/first_run.bin");
    let key_file = Path::new("./data/coded_key.bin");
    let domain_salt = b"acme.app.prod";

    // Enrolls on first run; verifies in constant time on subsequent runs
    let device_key = enroll_or_verify_startup(state_file, key_file, domain_salt)
        .map_err(|e| format!("Device verification failed: {e:?}"))?;

    // Gate a critical runtime constant using the derived 32-byte key
    let masked_config_magic: u64 = 0x9f8e_7d6c_5b4a_3928;
    let runtime_magic = unmask_word(&device_key.0, 0, masked_config_magic)?;

    println!("Runtime unmasked value: 0x{runtime_magic:016x}");
    Ok(())
}

```

### C / C++ FFI Integration

Link against `libzakanto_core.a` (or a compiled shared library) and include `include/zakanto.h`:

```c
#include "zakanto.h"

ZakantoSignals signals;
uint8_t derived_key[32];

if (zakanto_collect_signals(first_run, now, machine_id_hash64, -1, 0, seed, &signals) == ZAKANTO_OK) {
    zakanto_derive_key(&signals, salt, salt_len, machine_id, mid_len, derived_key, 32);
}

```

### Python (`ctypes` & `zakanto-keygen` CLI)

Load a shared library (`libzakanto_core.so`) with `ctypes` using `ZakantoSignals` and pre-allocated byte buffers for ~0.5–1.3 µs/op in-process calls, and invoke `bin/zakanto-keygen` (`keygen`, `sign`, `inspect`) via `subprocess` for offline Ed25519 keypair and KZLC license workflows.

---

## Building, Testing & Release Automation

### Prerequisites

* **Rust** (Cargo & `bindgen` build dependencies; optional `cargo-nextest` for local test runs)
* **Zig 0.17.1** (`zig` available in `PATH`, matching `.minimum_zig_version = "0.17.1"` in `zig_core/build.zig.zon`)

### Build Release Library & CLI

```bash
cargo build --release

```

### Run Rust + FFI Integration & Load Tests

```bash
cargo nextest run --release --nocapture

```

### Run Zig Core Unit Benchmarks

```bash
cd zig_core
zig build test -Doptimize=ReleaseFast --summary all

```

### Release Workflow (`v0.2.0`+)

`.github/workflows/release.yml` runs on `v*` tag pushes and manual `workflow_dispatch` across Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and Windows (`x86_64`):

* Executes `zig build test -Doptimize=ReleaseFast --summary all` and cross-target `zig build -Doptimize=ReleaseFast -Dtarget=...` in `zig_core`.
* Compiles the release Rust crate and `zakanto-keygen` binary, runs `cargo test --release --target ...`, and executes a `zakanto-keygen --help` smoke check before staging `.tar.gz` / `.zip` archives and publishing the GitHub Release.

---

## Supported Targets

`build.rs` automatically maps Cargo target triples to Zig cross-compilation targets (`-fPIC` enabled):

* **Linux:** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`
* **Windows:** `x86_64-pc-windows-msvc`, `x86_64-pc-windows-gnu`, `aarch64-pc-windows-msvc`
* **macOS & iOS:** `x86_64-apple-darwin`, `aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`
* **Android:** `aarch64-linux-android`, `x86_64-linux-android`

---

## Licensing & Commercial Inquiries

* **Open-Core / Standard SDK:** Licensed under the **Apache License 2.0** (see `LICENSE`).
* **Private Enterprise Builds & Custom Bindings:** For private builds, custom binary sealing configurations, or dedicated **Python**, **JS/TS**, **Java**, **Rust**, or **C/C++** integration support, reach out to arrange a commercial build and support contract.
