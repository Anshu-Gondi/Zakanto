use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};
use zakanto::license::{
    verify_signed_license_at, LicensePayload, LICENSE_MAGIC, LICENSE_VERSION, PAYLOAD_LEN,
    SIGNATURE_LEN, TOKEN_LEN,
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_u8(val: &str, flag: &str) -> Result<u8, String> {
    val.parse::<u8>()
        .map_err(|_| format!("invalid value '{val}' for {flag} (expected u8)"))
}

fn parse_u64(val: &str, flag: &str) -> Result<u64, String> {
    val.parse::<u64>()
        .map_err(|_| format!("invalid value '{val}' for {flag} (expected u64)"))
}

fn parse_license_id(raw: &str) -> Result<[u8; 16], String> {
    let bytes = raw.as_bytes();
    if bytes.len() > 16 {
        return Err(format!(
            "--id must be at most 16 bytes, got {} bytes",
            bytes.len()
        ));
    }
    let mut id = [0u8; 16];
    id[..bytes.len()].copy_from_slice(bytes);
    Ok(id)
}

fn format_license_id(id: &[u8; 16]) -> String {
    let trimmed = id.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let slice = &id[..trimmed];
    if slice.iter().all(|b| b.is_ascii_graphic() || *b == b'-' || *b == b'_') {
        String::from_utf8_lossy(slice).into_owned()
    } else {
        slice.iter().map(|b| format!("{b:02x}")).collect::<String>()
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut sk_path: Option<PathBuf> = None;
    let mut pk_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sk" => {
                i += 1;
                sk_path = Some(PathBuf::from(args.get(i).ok_or("missing value for --sk")?));
            }
            "--pk" => {
                i += 1;
                pk_path = Some(PathBuf::from(args.get(i).ok_or("missing value for --pk")?));
            }
            other => return Err(format!("unknown flag '{other}' for keygen")),
        }
        i += 1;
    }

    let sk_path = sk_path.ok_or("keygen requires --sk <signing_key.bin>")?;
    let pk_path = pk_path.ok_or("keygen requires --pk <verifying_key.bin>")?;

    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    ensure_parent_dir(&sk_path)?;
    ensure_parent_dir(&pk_path)?;

    fs::write(&sk_path, signing_key.to_bytes())
        .map_err(|e| format!("failed to write signing key '{}': {e}", sk_path.display()))?;
    fs::write(&pk_path, verifying_key.to_bytes())
        .map_err(|e| format!("failed to write verifying key '{}': {e}", pk_path.display()))?;

    let pk_hex: String = verifying_key
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("Generated Ed25519 keypair");
    println!("  sk: {}", sk_path.display());
    println!("  pk: {}", pk_path.display());
    println!("  pk_hex: {pk_hex}");
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let mut sk_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut id_raw: Option<String> = None;
    let mut tier: u8 = 1;
    let mut max_devices: u8 = 1;
    let mut issued_unix: Option<u64> = None;
    let mut expires_unix: u64 = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sk" => {
                i += 1;
                sk_path = Some(PathBuf::from(args.get(i).ok_or("missing value for --sk")?));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("missing value for --out")?));
            }
            "--id" => {
                i += 1;
                id_raw = Some(args.get(i).ok_or("missing value for --id")?.clone());
            }
            "--tier" => {
                i += 1;
                tier = parse_u8(args.get(i).ok_or("missing value for --tier")?, "--tier")?;
            }
            "--max-devices" => {
                i += 1;
                max_devices = parse_u8(
                    args.get(i).ok_or("missing value for --max-devices")?,
                    "--max-devices",
                )?;
            }
            "--issued" => {
                i += 1;
                issued_unix = Some(parse_u64(
                    args.get(i).ok_or("missing value for --issued")?,
                    "--issued",
                )?);
            }
            "--expires" => {
                i += 1;
                expires_unix = parse_u64(
                    args.get(i).ok_or("missing value for --expires")?,
                    "--expires",
                )?;
            }
            other => return Err(format!("unknown flag '{other}' for sign")),
        }
        i += 1;
    }

    let sk_path = sk_path.ok_or("sign requires --sk <signing_key.bin>")?;
    let out_path = out_path.ok_or("sign requires --out <license.bin>")?;
    let id_raw = id_raw.ok_or("sign requires --id <license_id>")?;

    let sk_bytes = fs::read(&sk_path)
        .map_err(|e| format!("failed to read signing key '{}': {e}", sk_path.display()))?;
    if sk_bytes.len() != 32 {
        return Err(format!(
            "invalid signing key length: expected 32 bytes, got {}",
            sk_bytes.len()
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&sk_bytes);
    let signing_key = SigningKey::from_bytes(&seed);

    let license_id = parse_license_id(&id_raw)?;
    let issued_unix = issued_unix.unwrap_or_else(now_unix_secs);

    let payload = LicensePayload {
        version: LICENSE_VERSION,
        license_id,
        tier,
        max_devices,
        issued_unix,
        expires_unix,
    };
    let encoded = payload.encode();
    let signature = signing_key.sign(&encoded);

    let mut token = Vec::with_capacity(TOKEN_LEN);
    token.extend_from_slice(&encoded);
    token.extend_from_slice(&signature.to_bytes());

    // Self-check before writing
    let pk_bytes = signing_key.verifying_key().to_bytes();
    let _ = verify_signed_license_at(&token, &pk_bytes, issued_unix)
        .map_err(|e| format!("generated token failed self-verification: {e:?}"))?;

    ensure_parent_dir(&out_path)?;
    fs::write(&out_path, &token)
        .map_err(|e| format!("failed to write token '{}': {e}", out_path.display()))?;

    println!("Issued signed license token ({} bytes)", token.len());
    println!("  out: {}", out_path.display());
    println!("  magic: {}", String::from_utf8_lossy(LICENSE_MAGIC));
    println!("  license_id: {}", format_license_id(&license_id));
    println!("  tier: {tier}");
    println!("  max_devices: {max_devices}");
    println!("  issued_unix: {issued_unix}");
    println!("  expires_unix: {expires_unix}");
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let mut pk_path: Option<PathBuf> = None;
    let mut token_path: Option<PathBuf> = None;
    let mut at_unix: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pk" => {
                i += 1;
                pk_path = Some(PathBuf::from(args.get(i).ok_or("missing value for --pk")?));
            }
            "--token" => {
                i += 1;
                token_path = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --token")?,
                ));
            }
            "--at" => {
                i += 1;
                at_unix = Some(parse_u64(
                    args.get(i).ok_or("missing value for --at")?,
                    "--at",
                )?);
            }
            other => return Err(format!("unknown flag '{other}' for inspect")),
        }
        i += 1;
    }

    let pk_path = pk_path.ok_or("inspect requires --pk <verifying_key.bin>")?;
    let token_path = token_path.ok_or("inspect requires --token <license.bin>")?;

    let pk_bytes_vec = fs::read(&pk_path)
        .map_err(|e| format!("failed to read verifying key '{}': {e}", pk_path.display()))?;
    if pk_bytes_vec.len() != 32 {
        return Err(format!(
            "invalid verifying key length: expected 32 bytes, got {}",
            pk_bytes_vec.len()
        ));
    }
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(&pk_bytes_vec);

    let token = fs::read(&token_path)
        .map_err(|e| format!("failed to read token '{}': {e}", token_path.display()))?;
    let check_time = at_unix.unwrap_or_else(now_unix_secs);

    let payload = verify_signed_license_at(&token, &pk_bytes, check_time)
        .map_err(|e| format!("license verification failed ({e:?})"))?;

    println!("Status: VALID");
    println!("  version: {}", payload.version);
    println!("  license_id: {}", format_license_id(&payload.license_id));
    println!("  tier: {}", payload.tier);
    println!("  max_devices: {}", payload.max_devices);
    println!("  issued_unix: {}", payload.issued_unix);
    println!("  expires_unix: {}", payload.expires_unix);
    println!("  payload_bytes: {PAYLOAD_LEN}, sig_bytes: {SIGNATURE_LEN}, total: {}", token.len());
    Ok(())
}

fn print_usage() {
    eprintln!(
        "\
zakanto-keygen — offline Ed25519 keypair & KZLC license signer

USAGE:
  zakanto-keygen keygen  --sk <sk.bin> --pk <pk.bin>
  zakanto-keygen sign    --sk <sk.bin> --out <license.bin> --id <id> [--tier <u8>] [--max-devices <u8>] [--issued <unix>] [--expires <unix>]
  zakanto-keygen inspect --pk <pk.bin> --token <license.bin> [--at <unix>]"
    );
}

fn main() {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() {
        print_usage();
        process::exit(2);
    }

    let subcmd = args.remove(0);
    let res = match subcmd.as_str() {
        "keygen" => cmd_keygen(&args),
        "sign" => cmd_sign(&args),
        "inspect" => cmd_inspect(&args),
        "-h" | "--help" | "help" => {
            print_usage();
            return;
        }
        other => Err(format!("unknown subcommand '{other}'")),
    };

    if let Err(msg) = res {
        eprintln!("error: {msg}");
        process::exit(1);
    }
}
