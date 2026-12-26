// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//
// Zakanto — local-first licensing, cryptographic token verification,
// and hardware-binding SDK.
//
// Copyright (C) 2026 Anshu Gondi
//
// This file is part of Zakanto v0.3.0 and later editions (covering
// the native Zig/C-ABI core, language consumers/wrappers, and
// compatibility shims). It is dual-licensed under the GNU General
// Public License v3 (GPLv3) OR the Zakanto Commercial License — see
// LICENSE and COMMERCIAL-LICENSE.md at the repository root.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cargo_target_to_zig_target(target: &str) -> Option<&'static str> {
    match target {
        "x86_64-unknown-linux-gnu" => Some("x86_64-linux-gnu"),
        "aarch64-unknown-linux-gnu" => Some("aarch64-linux-gnu"),
        "x86_64-pc-windows-msvc" => Some("x86_64-windows-msvc"),
        "x86_64-pc-windows-gnu" => Some("x86_64-windows-gnu"),
        "aarch64-pc-windows-msvc" => Some("aarch64-windows-msvc"),
        "x86_64-apple-darwin" => Some("x86_64-macos"),
        "aarch64-apple-darwin" => Some("aarch64-macos"),
        "aarch64-apple-ios" => Some("aarch64-ios"),
        "aarch64-apple-ios-sim" => Some("aarch64-ios-simulator"),
        "aarch64-linux-android" => Some("aarch64-linux-android"),
        "x86_64-linux-android" => Some("x86_64-linux-android"),
        _ => None,
    }
}

fn find_zig_bin() -> PathBuf {
    if let Ok(explicit) = env::var("ZIG_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }

    let fallback = PathBuf::from("/opt/zig/zig-x86_64-linux-0.17.1/zig");
    if fallback.is_file() {
        return fallback;
    }

    PathBuf::from("zig")
}

fn find_zig_include_dir(zig_bin: &Path) -> Option<PathBuf> {
    let fallback = PathBuf::from("/opt/zig/zig-x86_64-linux-0.17.1/lib/include");
    if fallback.is_dir() {
        return Some(fallback);
    }

    let resolved = if zig_bin.is_absolute() {
        fs::canonicalize(zig_bin).unwrap_or_else(|_| zig_bin.to_path_buf())
    } else {
        let path_var = env::var_os("PATH")?;
        env::split_paths(&path_var)
            .map(|dir| dir.join(zig_bin))
            .find(|p| p.is_file())
            .and_then(|p| fs::canonicalize(&p).ok())?
    };

    let root = resolved.parent()?.parent()?;
    let inc = root.join("lib/include");
    inc.is_dir().then_some(inc)
}

fn emit_build_seal(out_dir: &Path, profile: &str, target: &str) {
    println!("cargo:rerun-if-env-changed=ZAKANTO_BUILD_SECRET");

    let extra_secret = env::var("ZAKANTO_BUILD_SECRET").unwrap_or_default();
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;

    for &b in profile.as_bytes() {
        seed = seed.rotate_left(7) ^ (b as u64);
        seed = seed.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    for &b in target.as_bytes() {
        seed = seed.rotate_left(11) ^ (b as u64);
        seed = seed.wrapping_mul(0x94d0_49bb_1331_11eb);
    }
    for &b in extra_secret.as_bytes() {
        seed = seed.rotate_left(13) ^ (b as u64);
        seed = seed.wrapping_mul(0xd6e8_feb8_6659_fd93);
    }

    let seal_code = format!(
        "pub const ZAKANTO_BUILD_SEAL_U64: u64 = 0x{seed:016x};\n\
         pub const ZAKANTO_BUILD_SEAL_BYTES: [u8; 8] = {seed:#018x}_u64.to_le_bytes();\n"
    );
    fs::write(out_dir.join("build_seal.rs"), seal_code).expect("failed to write build_seal.rs");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    // consumers/rust -> zakanto-native
    let native_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("failed to resolve zakanto-native root")
        .to_path_buf();

    let zig_build_file = native_root.join("build.zig");
    let header_path = native_root.join("include/zakanto.h");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let zig_prefix = out_dir.join("zig-install");

    let target = env::var("TARGET").unwrap();
    let profile = env::var("PROFILE").unwrap();
    let optimize = if profile == "release" {
        "ReleaseFast"
    } else {
        "Debug"
    };
    let zig_profile = if profile == "release" {
        "release"
    } else {
        "debug"
    };

    let encrypter_enabled = env::var_os("CARGO_FEATURE_ENCRYPTER").is_some();
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_ENCRYPTER");

    emit_build_seal(&out_dir, &profile, &target);

    let zig_bin = find_zig_bin();

    // 1. Run `zig build` against zakanto-native/build.zig with isolated cache/prefix.
    let mut cmd = Command::new(&zig_bin);
    cmd.current_dir(&native_root)
        .arg("build")
        .arg("--build-file")
        .arg(&zig_build_file)
        .arg("--prefix")
        .arg(&zig_prefix)
        .arg("--cache-dir")
        .arg(out_dir.join("zig-cache"))
        .arg(format!("-Doptimize={optimize}"))
        .arg(format!("-Dprofile={zig_profile}"));

    if encrypter_enabled {
        cmd.arg("-Denable-encrypter=true");
    }

    if let Some(zig_target) = cargo_target_to_zig_target(&target) {
        cmd.arg(format!("-Dtarget={zig_target}"));
    }

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to run `{}` build: {e}", zig_bin.display()));
    assert!(status.success(), "`zig build` failed for zakanto-native");

    let lib_dir = zig_prefix.join("lib");

    // 2. Ensure `libzakanto.a` exists for `-windows-gnu` static linking if needed.
    if target.ends_with("-windows-gnu") {
        let msvc_style_lib = lib_dir.join("zakanto.lib");
        let gnu_style_lib = lib_dir.join("libzakanto.a");
        if msvc_style_lib.exists() && !gnu_style_lib.exists() {
            fs::copy(&msvc_style_lib, &gnu_style_lib)
                .expect("failed to copy zakanto.lib to libzakanto.a");
        }
    }

    for rel in [
        "build.zig",
        "build.zig.zon",
        "include/zakanto.h",
        "src/c_api.zig",
        "src/crypto.zig",
        "src/encrypter.zig",
        "src/encrypter_api.zig",
        "src/enrollment.zig",
        "src/lib.zig",
        "src/license.zig",
        "src/seal.zig",
        "src/signals.zig",
        "src/types.zig",
    ] {
        println!("cargo:rerun-if-changed={}", native_root.join(rel).display());
    }

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=zakanto");

    // 3. Configure target triple and cross-compilation headers for bindgen.
    let clang_target = match target.as_str() {
        "aarch64-linux-android" | "x86_64-linux-android" => format!("{target}24"),
        "aarch64-apple-ios-sim" => "arm64-apple-ios14.0-simulator".to_string(),
        _ => target.clone(),
    };

    let mut bindgen_builder = bindgen::Builder::default()
        .header(header_path.to_str().unwrap())
        .clang_arg(format!("--target={clang_target}"))
        .allowlist_function("zakanto_.*")
        .allowlist_type("Zakanto.*")
        .rustified_enum("ZakantoStatus")
        .rustified_enum("ZakantoCpuFeatures")
        .derive_default(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));

    if encrypter_enabled {
        bindgen_builder = bindgen_builder.clang_arg("-DZAKANTO_HAS_ENCRYPTER=1");
    }

    if target.contains("-apple-") {
        if let Some(zig_include) = find_zig_include_dir(&zig_bin) {
            bindgen_builder = bindgen_builder
                .clang_arg("-nostdinc")
                .clang_arg(format!("-isystem{}", zig_include.display()));
        }
    }

    let bindings = bindgen_builder
        .generate()
        .expect("failed to generate bindgen bindings for zakanto.h");

    bindings
        .write_to_file(out_dir.join("bindings.rs"))
        .expect("failed to write bindings.rs");
}
