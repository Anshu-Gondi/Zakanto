# `Zakanto`

**High-performance, offline-first device fingerprinting, cryptographic key derivation, and runtime integrity gating SDK & CLI.**

Originally engineered as the core integrity and hardware-binding engine inside **Kinetib**, `Zakanto` is extracted as a standalone, zero-bloat SDK and operator CLI for businesses shipping local-first applications, native software, games, and edge/on-premise tools.

It binds application execution and runtime parameters to a target machine using a zero-allocation **Zig 0.17.1** cryptographic/SIMD core paired with a safe **Rust** OS-abstraction, license recovery, and C-ABI FFI layer. Designed for deterministic native execution, it operates within a strict **< 1 MB memory footprint** and executes hot-path cryptographic operations in **sub-microsecond (< 1 µs) latency**.

---

## Integration & Enterprise Delivery Model

`Zakanto` is built around a clean, dependency-free native boundary so your core protection stays decoupled from heavy runtime wrappers:

- **Standard Native SDK (Rust & C/C++):** Direct Rust crate integration (`rlib`) and stable C-ABI static/shared libraries (`libzakanto.a` / `libzakanto.so` / `zakanto.dll` + `include/zakanto.h`) for native C, C++, Zig, and Rust codebases.
- **Standalone Operator CLI (`zakanto-keygen`):** Offline Ed25519 keypair generation and signed license token minting (`tier`, `max_devices`, `expires_unix`, hardware/domain binding) for vendors and release pipelines.
- **B2B Private Builds & Custom Language Bridges:** For enterprise teams requiring private customized builds, dedicated domain salts/sealing profiles, or managed bindings into **Python**, **JavaScript/TypeScript**, **Java**, or custom **Rust / C / C++** architectures, private commercial builds and integration agreements are available upon request.

---

## Core Architecture

Rather than relying on a single binary `if (is_valid)` branch that can be trivially patched in a disassembler, `Zakanto` uses **keyed computation (runtime unmasking)**:

1. **OS & Hardware Signal Collection (Rust + Zig):**
   - **OS Identifiers:** Collects and normalizes platform-specific machine identifiers (Linux `/etc/machine-id` & DMI UUID, Windows Registry `MachineGuid`, macOS `IOPlatformUUID`, Android `ro.build.fingerprint`).
   - **CPU & SIMD Profiling:** Probes logical thread counts, ISA feature flags (`SSE4.2`, `AVX2`, `AVX-512`, `NEON`, `DOTPROD`, `AES-NI`), and executes an 8-lane `@mulAdd` vector checksum.
   - **Install Anchor:** Tracks persistent `first_run_unix_secs` alongside per-run telemetry and entropy seeds.

2. **Blake3 Key Derivation (Zig):**
   - Derives a deterministic, 64-byte cache-aligned 256-bit device key (`AlignedKey32`) using domain-separated **Blake3** (`kinetib.zakanto.v3`) over the normalized OS ID, domain salt, SIMD checksum, CPU features, and install timestamp.

3. **Constant-Time Verification, Sealing & Runtime Unmasking (Zig + Rust):**
   - Verifies enrolled keys via constant-time bitwise XOR accumulation (`zakanto_verify_key_ct`) to eliminate early-exit timing side channels.
   - Supports Ed25519 signed license validation, local binding integrity audits, and hardware re-bind recovery workflows (`enrollment.rs`, `license.rs`, `seal.rs`).
   - Exposes `zakanto_unmask_word` to derive key-dependent 64-bit runtime constants/gates—if a binary is cloned to an unauthorized machine, derived runtime values corrupt naturally without brittle branch checks.

---

## Directory Structure

```text
Zakanto/
├── Cargo.toml
├── build.rs                  # Cross-target Zig build & bindgen C-ABI generator
├── readme.md
├── include/
│   └── zakanto.h             # Stable C ABI header for C, C++, Rust, and FFI consumers
├── src/
│   ├── lib.rs                # Public SDK surface & re-exports
│   ├── ffi.rs                # Safe Rust bindings over the Zig C-ABI core
│   ├── signals.rs            # Cross-platform OS hardware/machine ID collectors
│   ├── enrollment.rs         # First-run enrollment, startup verification, & recovery
│   ├── license.rs            # Signed license token parsing & Ed25519 verification
│   ├── seal.rs               # Runtime sealing & integrity auditing
│   ├── error.rs              # Structured SDK error types
│   └── bin/
│       └── zakanto-keygen.rs # Offline keypair & signed license generator CLI
└── zig_core/
    ├── build.zig             # Zig 0.17.1 static PIC library build configuration
    ├── build.zig.zon         # Zig package manifest
    └── src/
        ├── lib.zig           # C ABI entrypoints (zakanto_*) & benchmark suite
        ├── types.zig         # C-compatible Status, CpuFeatures, & Signals structs
        ├── signals.zig       # SIMD vector probe, CPU feature flags, & entropy mix
        └── crypto.zig        # Blake3 key derivation, CT verify, & word unmasking
```

---

## Performance & Memory Budget

* **Memory Footprint:** Zero heap allocations on the hot path. Uses 64-byte cache-aligned structures (`AlignedKey32`, `DOMAIN_PAD`) to prevent false sharing across worker threads, staying well below the **1 MB** budget.
* **Measured Latency (`ReleaseFast` / `--release`):**
* **Key Derivation (`deriveKey32`):** ~0.33 µs/op
* **Runtime Unmasking (`unmaskWord`):** ~0.45 µs/op
* **Multi-Threaded Rust + FFI Throughput (8 threads, 80,000 ops):** ~0.29 µs/op (comfortably under the 5–25 µs target ceiling)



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

Link against the compiled native library (`libzakanto.a` / `libzakanto.so` / `zakanto.dll`) and include `include/zakanto.h`:

```c
#include "zakanto.h"

ZakantoSignals signals;
uint8_t derived_key[32];

if (zakanto_collect_signals(first_run, now, -1, 0, seed, &signals) == ZAKANTO_OK) {
    zakanto_derive_key(&signals, salt, salt_len, machine_id, mid_len, derived_key, 32);
}
```

---

## Building & Testing

### Prerequisites

* **Rust** (Cargo & `bindgen` build dependencies)
* **Zig 0.17.1** (`zig` available in `PATH`)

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
