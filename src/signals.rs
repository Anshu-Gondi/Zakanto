use crate::error::ZakantoError;
use crate::ffi::{self, ffi_collect_signals};
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CLOCK_ROLLBACK_TOLERANCE_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedClockState {
    pub first_run_unix: u64,
    pub last_seen_unix: u64,
}

fn hash_bytes_64(data: &[u8]) -> u64 {
    fn mix64(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    let mut state: u64 = 0x5a61_6b61_6e74_6f31 ^ 0x4b69_6e65_7469_6232;
    state ^= (data.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    state = mix64(state);

    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let lane = u64::from_le_bytes(chunk.try_into().unwrap());
        state ^= mix64(lane.wrapping_add(0xa076_1d64_78bd_642f));
        state = state.rotate_left(27).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        let lane = u64::from_le_bytes(tail);
        state ^= mix64(lane ^ (rem.len() as u64));
        state = state.rotate_left(31).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }

    mix64(state)
}

pub fn collect_normalized_machine_id() -> Vec<u8> {
    let mut parts: Vec<String> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        for p in [
            "/etc/machine-id",
            "/var/lib/dbus/machine-id",
            "/sys/class/dmi/id/product_uuid",
        ] {
            if let Ok(content) = fs::read_to_string(p) {
                let norm = content.trim().to_ascii_lowercase();
                if !norm.is_empty() && !parts.contains(&norm) {
                    parts.push(norm);
                }
            }
        }
        if let Ok(prop) = Command::new("getprop").arg("ro.build.fingerprint").output() {
            if prop.status.success() {
                let norm = String::from_utf8_lossy(&prop.stdout)
                    .trim()
                    .to_ascii_lowercase();
                if !norm.is_empty() && !parts.contains(&norm) {
                    parts.push(norm);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .output()
        {
            if out.status.success() {
                let norm = String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .to_ascii_lowercase();
                if !norm.is_empty() {
                    parts.push(norm);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut found_specific = false;
                for line in text.lines() {
                    if line.contains("IOPlatformUUID") || line.contains("IOPlatformSerialNumber") {
                        let norm = line.trim().to_ascii_lowercase();
                        if !norm.is_empty() && !parts.contains(&norm) {
                            parts.push(norm);
                            found_specific = true;
                        }
                    }
                }
                if !found_specific {
                    let norm = text.trim().to_ascii_lowercase();
                    if !norm.is_empty() && !parts.contains(&norm) {
                        parts.push(norm);
                    }
                }
            }
        }
    }

    if parts.is_empty() {
        if let Ok(host) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
            let norm = host.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                parts.push(norm);
            }
        }
    }

    parts.join("|").into_bytes()
}

pub fn collect_machine_id_hash64() -> u64 {
    let raw = collect_normalized_machine_id();
    hash_bytes_64(&raw)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn runtime_entropy_seed() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(now_unix_secs());
    hasher.finish()
}

fn encode_clock_state(state: PersistedClockState) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&state.first_run_unix.to_le_bytes());
    buf[8..16].copy_from_slice(&state.last_seen_unix.to_le_bytes());
    buf
}

fn decode_clock_state(bytes: &[u8]) -> Result<PersistedClockState, ZakantoError> {
    if bytes.len() == 16 {
        let mut first_arr = [0u8; 8];
        let mut last_arr = [0u8; 8];
        first_arr.copy_from_slice(&bytes[0..8]);
        last_arr.copy_from_slice(&bytes[8..16]);
        let first_run_unix = u64::from_le_bytes(first_arr);
        let last_seen_unix = u64::from_le_bytes(last_arr);
        return Ok(PersistedClockState {
            first_run_unix,
            last_seen_unix,
        });
    }

    if bytes.len() == 8 {
        let mut first_arr = [0u8; 8];
        first_arr.copy_from_slice(&bytes[0..8]);
        let first_run_unix = u64::from_le_bytes(first_arr);
        return Ok(PersistedClockState {
            first_run_unix,
            last_seen_unix: first_run_unix,
        });
    }

    Err(ZakantoError::IoError)
}

fn write_clock_state_atomic(
    state_file: &Path,
    state: PersistedClockState,
) -> Result<(), ZakantoError> {
    if let Some(parent) = state_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| ZakantoError::IoError)?;
        }
    }
    let encoded = encode_clock_state(state);
    let tmp_path = state_file.with_extension("clk.tmp");
    fs::write(&tmp_path, encoded).map_err(|_| ZakantoError::IoError)?;
    if fs::rename(&tmp_path, state_file).is_err() {
        fs::write(state_file, encoded).map_err(|_| ZakantoError::IoError)?;
        let _ = fs::remove_file(&tmp_path);
    }
    Ok(())
}

/// Checks monotonic clock progression at `now_secs` using `state_file` without
/// mutating `last_seen_unix`.
pub fn check_clock_monotonicity_at(state_file: &Path, now_secs: u64) -> Result<(), ZakantoError> {
    if !state_file.exists() {
        return Ok(());
    }
    let bytes = fs::read(state_file).map_err(|_| ZakantoError::IoError)?;
    let state = decode_clock_state(&bytes)?;
    if now_secs.saturating_add(CLOCK_ROLLBACK_TOLERANCE_SECS) < state.last_seen_unix {
        return Err(ZakantoError::ClockRollback);
    }
    Ok(())
}

fn load_and_advance_clock_state(
    state_file: &Path,
    now_secs: u64,
) -> Result<PersistedClockState, ZakantoError> {
    if state_file.exists() {
        let bytes = fs::read(state_file).map_err(|_| ZakantoError::IoError)?;
        let current = decode_clock_state(&bytes)?;

        if now_secs.saturating_add(CLOCK_ROLLBACK_TOLERANCE_SECS) < current.last_seen_unix {
            return Err(ZakantoError::ClockRollback);
        }

        let updated = PersistedClockState {
            first_run_unix: current.first_run_unix,
            last_seen_unix: now_secs.max(current.last_seen_unix),
        };

        if updated != current || bytes.len() != 16 {
            write_clock_state_atomic(state_file, updated)?;
        }
        return Ok(updated);
    }

    let initial = PersistedClockState {
        first_run_unix: now_secs,
        last_seen_unix: now_secs,
    };
    write_clock_state_atomic(state_file, initial)?;
    Ok(initial)
}

fn read_battery_info() -> (i32, u32) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw_cap) = fs::read_to_string("/sys/class/power_supply/BAT0/capacity") {
            if let Ok(pct) = raw_cap.trim().parse::<i32>() {
                let charging = fs::read_to_string("/sys/class/power_supply/BAT0/status")
                    .map(|s| {
                        let st = s.trim();
                        if st == "Charging" || st == "Full" {
                            1
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0);
                return (pct, charging);
            }
        }
    }

    (-1, 0)
}

pub fn collect_signals(state_file: &Path) -> Result<ffi::raw::ZakantoSignals, ZakantoError> {
    let now_secs = now_unix_secs();
    let clock_state = load_and_advance_clock_state(state_file, now_secs)?;
    let machine_id_hash64 = collect_machine_id_hash64();
    let (battery_percent, battery_charging) = read_battery_info();
    let entropy_seed = runtime_entropy_seed();

    ffi_collect_signals(
        clock_state.first_run_unix,
        now_secs,
        machine_id_hash64,
        battery_percent,
        battery_charging,
        entropy_seed,
    )
}
