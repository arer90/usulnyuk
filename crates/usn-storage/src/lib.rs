//! Bad-Sector Diagnostics, Bit-Rot Scrubbing & Reed-Solomon Self-Healing (`usn-storage`)
//!
//! Protects critical server configs, databases, and ML datasets against both:
//! 1. Physical/logical bad sectors and silent bit-rot
//! 2. Partial ransomware overwrites before HWN freezes the attacker
//!
//! Features:
//! - Non-destructive SMART / NVMe health telemetry collection
//! - Sector-level BLAKE3 integrity scrubbing
//! - SIMD Reed-Solomon erasure coding (`reed-solomon-simd`) for byte-exact self-healing
//! - Safe multi-pass sector rescue (`ddrescue`-style non-destructive copy)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use usn_crypto::blake3_hash;

pub const DEFAULT_DATA_SHARDS: usize = 8;
pub const DEFAULT_PARITY_SHARDS: usize = 2;
pub const SECTOR_SIZE: usize = 4096;
const BINARY_FEC_MAGIC: &[u8; 8] = b"USNFEC01";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Reed-Solomon error: {0}")]
    ReedSolomon(String),
    #[error("Unrecoverable corruption: {corrupted} shards damaged, max recoverable is {max_recoverable}")]
    Unrecoverable {
        corrupted: usize,
        max_recoverable: usize,
    },
    #[error("Parity sidecar not found at {0}")]
    MissingParity(PathBuf),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FecSidecar {
    pub version: u32,
    pub original_path: String,
    pub original_size: u64,
    pub original_blake3: String,
    pub created_at: DateTime<Utc>,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub shard_len: usize,
    pub data_shard_hashes: Vec<String>,
    pub parity_shard_hashes: Vec<String>,
    /// Legacy v1 JSON hex storage (empty in compact v2 binary `USNFEC01` files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parity_shards_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubAndHealReport {
    pub target_path: String,
    pub intact: bool,
    pub damaged_data_shards: Vec<usize>,
    pub damaged_parity_shards: Vec<usize>,
    pub healed: bool,
    pub verified_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskHealthSummary {
    pub device: String,
    pub collector: String,
    pub status: String,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub nvme_media_errors: Option<u64>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeRescueReport {
    pub source: String,
    pub destination: String,
    pub total_sectors: u64,
    pub rescued_sectors: u64,
    pub failed_sector_indices: Vec<u64>,
}

/// Sidecar path convention: `<file>.usn.fec`
pub fn sidecar_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".usn.fec");
    PathBuf::from(os)
}

/// Split payload into `data_shards` equal-sized shards (aligned to 2 bytes as required by `reed-solomon-simd`).
fn split_into_shards(data: &[u8], data_shards: usize) -> (usize, Vec<Vec<u8>>) {
    let raw_shard_len = data.len().max(data_shards).div_ceil(data_shards);
    // `reed-solomon-simd` requires even shard size >= 2
    let shard_len = raw_shard_len.div_ceil(2) * 2;
    let mut shards = Vec::with_capacity(data_shards);
    for i in 0..data_shards {
        let start = i * shard_len;
        let end = (start + shard_len).min(data.len());
        let mut buf = vec![0u8; shard_len];
        if start < data.len() {
            let slice = &data[start..end];
            buf[..slice.len()].copy_from_slice(slice);
        }
        shards.push(buf);
    }
    (shard_len, shards)
}

/// Generate a Reed-Solomon + BLAKE3 self-healing parity sidecar for `target`.
pub fn protect_file(
    target: &Path,
    data_shards: usize,
    parity_shards: usize,
) -> Result<(PathBuf, FecSidecar), StorageError> {
    let data = fs::read(target)?;
    let original_blake3 = hex::encode(blake3_hash(&data));
    let (shard_len, shards) = split_into_shards(&data, data_shards);

    let recovery = reed_solomon_simd::encode(data_shards, parity_shards, &shards)
        .map_err(|e| StorageError::ReedSolomon(format!("{e:?}")))?;

    let data_shard_hashes = shards
        .iter()
        .map(|s| hex::encode(blake3_hash(s)))
        .collect();
    let parity_shard_hashes = recovery
        .iter()
        .map(|s| hex::encode(blake3_hash(s)))
        .collect();
    let sidecar = FecSidecar {
        version: 2,
        original_path: target.display().to_string(),
        original_size: data.len() as u64,
        original_blake3,
        created_at: Utc::now(),
        data_shards,
        parity_shards,
        shard_len,
        data_shard_hashes,
        parity_shard_hashes,
        parity_shards_hex: Vec::new(), // Stored as raw binary bytes after header (~25% overhead instead of 50%!)
    };

    let header_json = serde_json::to_vec(&sidecar)?;
    let total_bin_len = 8 + 4 + header_json.len() + (parity_shards * shard_len);
    let mut bin = Vec::with_capacity(total_bin_len);
    bin.extend_from_slice(BINARY_FEC_MAGIC);
    bin.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
    bin.extend_from_slice(&header_json);
    for p in &recovery {
        bin.extend_from_slice(p);
    }

    let sidecar_path = sidecar_path_for(target);
    fs::write(&sidecar_path, &bin)?;
    Ok((sidecar_path, sidecar))
}

/// Read either compact binary `USNFEC01` (v2, ~25% overhead) or legacy JSON (v1) sidecars seamlessly.
fn load_sidecar_and_parity(sidecar_path: &Path) -> Result<(FecSidecar, Vec<Vec<u8>>), StorageError> {
    let raw = fs::read(sidecar_path)?;
    if raw.len() >= 12 && &raw[0..8] == BINARY_FEC_MAGIC {
        let hdr_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        if raw.len() < 12 + hdr_len {
            return Err(StorageError::ReedSolomon("Truncated USNFEC01 header".into()));
        }
        let sidecar: FecSidecar = serde_json::from_slice(&raw[12..12 + hdr_len])?;
        let parity_region = &raw[12 + hdr_len..];
        let mut parity_vecs = Vec::with_capacity(sidecar.parity_shards);
        for i in 0..sidecar.parity_shards {
            let start = i * sidecar.shard_len;
            let end = start + sidecar.shard_len;
            if end <= parity_region.len() {
                parity_vecs.push(parity_region[start..end].to_vec());
            } else {
                parity_vecs.push(Vec::new());
            }
        }
        Ok((sidecar, parity_vecs))
    } else {
        // Legacy v1 JSON fallback
        let sidecar: FecSidecar = serde_json::from_slice(&raw)?;
        let parity_vecs = sidecar
            .parity_shards_hex
            .iter()
            .map(|h| hex::decode(h).unwrap_or_default())
            .collect();
        Ok((sidecar, parity_vecs))
    }
}

/// Verify a protected file against bit-rot / bad-sector corruption and optionally self-heal in-place.
pub fn verify_and_heal(target: &Path, apply_heal: bool) -> Result<ScrubAndHealReport, StorageError> {
    let sidecar_path = sidecar_path_for(target);
    if !sidecar_path.exists() {
        return Err(StorageError::MissingParity(sidecar_path));
    }
    let (sidecar, parity_bytes_list) = load_sidecar_and_parity(&sidecar_path)?;

    let current_bytes = fs::read(target).unwrap_or_default();
    let current_hash = hex::encode(blake3_hash(&current_bytes));

    // Fast path: full BLAKE3 matches perfectly
    if current_hash == sidecar.original_blake3 && current_bytes.len() as u64 == sidecar.original_size
    {
        return Ok(ScrubAndHealReport {
            target_path: target.display().to_string(),
            intact: true,
            damaged_data_shards: vec![],
            damaged_parity_shards: vec![],
            healed: false,
            verified_blake3: current_hash,
        });
    }

    // Reconstruct shard views from current (possibly corrupted/truncated) file
    let mut current_shards = Vec::with_capacity(sidecar.data_shards);
    for i in 0..sidecar.data_shards {
        let start = i * sidecar.shard_len;
        let end = (start + sidecar.shard_len).min(current_bytes.len());
        let mut buf = vec![0u8; sidecar.shard_len];
        if start < current_bytes.len() {
            let slice = &current_bytes[start..end];
            buf[..slice.len()].copy_from_slice(slice);
        }
        current_shards.push(buf);
    }

    let mut damaged_data = Vec::new();
    let mut healthy_original: Vec<(usize, &[u8])> = Vec::new();
    for (idx, shard) in current_shards.iter().enumerate() {
        let h = hex::encode(blake3_hash(shard));
        if h != sidecar.data_shard_hashes[idx] {
            damaged_data.push(idx);
        } else {
            healthy_original.push((idx, shard.as_slice()));
        }
    }

    let mut parity_raw = Vec::with_capacity(sidecar.parity_shards);
    let mut damaged_parity = Vec::new();
    for (idx, bytes) in parity_bytes_list.into_iter().enumerate() {
        let h = hex::encode(blake3_hash(&bytes));
        if h != sidecar.parity_shard_hashes[idx] || bytes.len() != sidecar.shard_len {
            damaged_parity.push(idx);
            parity_raw.push(None);
        } else {
            parity_raw.push(Some(bytes));
        }
    }

    let healthy_recovery: Vec<(usize, &[u8])> = parity_raw
        .iter()
        .enumerate()
        .filter_map(|(i, opt)| opt.as_deref().map(|b| (i, b)))
        .collect();

    if damaged_data.len() > healthy_recovery.len() {
        return Err(StorageError::Unrecoverable {
            corrupted: damaged_data.len(),
            max_recoverable: healthy_recovery.len(),
        });
    }

    let mut healed = false;
    let mut final_hash = current_hash;

    if apply_heal && !damaged_data.is_empty() {
        let restored = reed_solomon_simd::decode(
            sidecar.data_shards,
            sidecar.parity_shards,
            healthy_original,
            healthy_recovery,
        )
        .map_err(|e| StorageError::ReedSolomon(format!("{e:?}")))?;

        let mut rebuilt = Vec::with_capacity(sidecar.data_shards * sidecar.shard_len);
        for (idx, shard) in current_shards.iter().enumerate().take(sidecar.data_shards) {
            if let Some(fixed) = restored.get(&idx) {
                rebuilt.extend_from_slice(fixed);
            } else {
                rebuilt.extend_from_slice(shard);
            }
        }
        rebuilt.truncate(sidecar.original_size as usize);

        let rebuilt_hash = hex::encode(blake3_hash(&rebuilt));
        if rebuilt_hash != sidecar.original_blake3 {
            return Err(StorageError::ReedSolomon(
                "reconstructed hash mismatch after decode".into(),
            ));
        }

        // Atomic write via temp file + rename
        let tmp = target.with_extension("usn.healing.tmp");
        fs::write(&tmp, &rebuilt)?;
        fs::rename(&tmp, target)?;
        healed = true;
        final_hash = rebuilt_hash;
    }

    Ok(ScrubAndHealReport {
        target_path: target.display().to_string(),
        intact: damaged_data.is_empty(),
        damaged_data_shards: damaged_data,
        damaged_parity_shards: damaged_parity,
        healed,
        verified_blake3: final_hash,
    })
}

/// Non-destructive `ddrescue`-style multi-pass sector rescue copy.
/// Copies healthy sectors first, retries failing sectors up to `max_retries`, zero-fills unrecoverable blocks
/// and reports exact failing sector offsets.
pub fn safe_rescue_file(
    source: &Path,
    dest: &Path,
    max_retries: usize,
) -> Result<SafeRescueReport, StorageError> {
    let mut src = File::open(source)?;
    let total_len = src.metadata()?.len();
    let total_sectors = total_len.div_ceil(SECTOR_SIZE as u64);

    let mut dst = File::create(dest)?;
    let mut buf = vec![0u8; SECTOR_SIZE];
    let mut rescued = 0u64;
    let mut failed = Vec::new();

    for sector_idx in 0..total_sectors {
        let offset = sector_idx * SECTOR_SIZE as u64;
        let expected = ((total_len - offset) as usize).min(SECTOR_SIZE);
        let mut ok = false;

        for _ in 0..=max_retries {
            if src.seek(SeekFrom::Start(offset)).is_ok()
                && src.read_exact(&mut buf[..expected]).is_ok()
            {
                dst.write_all(&buf[..expected])?;
                rescued += 1;
                ok = true;
                break;
            }
        }

        if !ok {
            // Preserve sector alignment with zero-fill and record failed index
            dst.write_all(&vec![0u8; expected])?;
            failed.push(sector_idx);
        }
    }
    dst.flush()?;

    Ok(SafeRescueReport {
        source: source.display().to_string(),
        destination: dest.display().to_string(),
        total_sectors,
        rescued_sectors: rescued,
        failed_sector_indices: failed,
    })
}

/// Collect non-destructive SMART / NVMe disk health status using available OS tools.
pub fn check_disk_health() -> Vec<DiskHealthSummary> {
    let mut results = Vec::new();

    // Try smartctl first (Linux / macOS / Windows with smartmontools)
    if let Ok(scan_out) = Command::new("smartctl").arg("--scan").output() {
        if scan_out.status.success() {
            let text = String::from_utf8_lossy(&scan_out.stdout);
            for line in text.lines() {
                if let Some(dev) = line.split_whitespace().next() {
                    let info = Command::new("smartctl")
                        .args(["-H", "-A", dev])
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                        .unwrap_or_default();
                    let status = if info.contains("PASSED") || info.contains("OK") {
                        "HEALTHY".to_string()
                    } else if info.is_empty() {
                        "REQUIRES_ELEVATED_PRIVILEGE".to_string()
                    } else {
                        "WARNING_CHECK_REQUIRED".to_string()
                    };
                    results.push(DiskHealthSummary {
                        device: dev.to_string(),
                        collector: "smartctl".into(),
                        status,
                        reallocated_sectors: parse_smart_attr(&info, "Reallocated_Sector_Ct"),
                        pending_sectors: parse_smart_attr(&info, "Current_Pending_Sector"),
                        nvme_media_errors: parse_nvme_attr(&info, "Media and Data Integrity Errors:"),
                        notes: vec!["Non-destructive SMART telemetry".into()],
                    });
                }
            }
        }
    }

    // macOS fallback via diskutil
    #[cfg(target_os = "macos")]
    if results.is_empty() {
        if let Ok(out) = Command::new("diskutil").args(["info", "disk0"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let smart_line = text
                    .lines()
                    .find(|l| l.contains("SMART Status"))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_else(|| "SMART Status: Unavailable".into());
                let status = if smart_line.contains("Verified") {
                    "HEALTHY".into()
                } else {
                    "CHECK_RECOMMENDED".into()
                };
                results.push(DiskHealthSummary {
                    device: "disk0".into(),
                    collector: "diskutil".into(),
                    status,
                    reallocated_sectors: None,
                    pending_sectors: None,
                    nvme_media_errors: None,
                    notes: vec![smart_line],
                });
            }
        }
    }

    if results.is_empty() {
        results.push(DiskHealthSummary {
            device: "host-storage".into(),
            collector: "fallback".into(),
            status: "TELEMETRY_UNAVAILABLE_RUN_WITH_SMARTCTL_OR_ROOT".into(),
            reallocated_sectors: None,
            pending_sectors: None,
            nvme_media_errors: None,
            notes: vec![
                "Install smartmontools or run with elevated permissions for raw SMART/NVMe counters; BLAKE3 + Reed-Solomon file-level self-healing works without root.".into(),
            ],
        });
    }

    results
}

fn parse_smart_attr(text: &str, name: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.contains(name))
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| v.parse::<u64>().ok())
}

fn parse_nvme_attr(text: &str, label: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.contains(label))
        .and_then(|l| l.split(':').nth(1))
        .and_then(|v| v.trim().replace(',', "").parse::<u64>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reed_solomon_heals_simulated_bad_sectors_and_partial_ransomware() {
        let dir = std::env::temp_dir().join(format!("usn_storage_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let file = dir.join("critical_model_weights.bin");
        let original: Vec<u8> = (0..65536).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        fs::write(&file, &original).unwrap();

        let (_sidecar_path, sidecar) =
            protect_file(&file, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS).unwrap();

        // Simulate bad-sector / partial ransomware overwrite wiping 2 separate shards!
        let mut corrupted = original.clone();
        let shard_len = sidecar.shard_len;
        for b in &mut corrupted[0..shard_len] {
            *b ^= 0xAA; // Destroy shard 0 completely
        }
        for b in &mut corrupted[(3 * shard_len)..(4 * shard_len)] {
            *b = 0x00; // Destroy shard 3 completely (bad sector zero-out)
        }
        fs::write(&file, &corrupted).unwrap();

        // Dry verify detects exact 2 damaged shards
        let dry = verify_and_heal(&file, false).unwrap();
        assert!(!dry.intact);
        assert_eq!(dry.damaged_data_shards, vec![0, 3]);
        assert!(!dry.healed);

        // Self-heal restores exact original bytes!
        let healed = verify_and_heal(&file, true).unwrap();
        assert!(healed.healed);
        assert_eq!(healed.verified_blake3, sidecar.original_blake3);
        assert_eq!(fs::read(&file).unwrap(), original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuzz_malformed_usnfec01_sidecar_returns_error_without_panic() {
        let dir = std::env::temp_dir().join(format!("usn_fec_fuzz_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim.bin");
        fs::write(&target, b"hello").unwrap();
        let sc = sidecar_path_for(&target);

        for bad in [
            &b"USNFEC01"[..],
            &b"USNFEC01\xff\xff\xff\xff"[..],
            &b"USNFEC01\x04\x00\x00\x00{bad"[..],
            &b"not json at all"[..],
        ] {
            fs::write(&sc, bad).unwrap();
            assert!(verify_and_heal(&target, true).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
