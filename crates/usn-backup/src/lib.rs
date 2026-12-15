//! Immutable, Deduplicated, Post-Quantum Signed Backup System (`usn-backup`)
//!
//! Designed to survive ransomware, server intrusion, and storage bad sectors simultaneously:
//! 1. **Content-Addressed Deduplication**: 64KB BLAKE3 chunks — incremental snapshots store only new blocks.
//! 2. **Adaptive Encryption**: Every chunk sealed via `usn-crypto` (Light ASCON/XChaCha20 -> AES-256-GCM -> PQC).
//! 3. **Post-Quantum Signed Manifests**: Signed with Hybrid `Ed25519 + ML-DSA-65` (FIPS 204) to prevent forged/poisoned backups.
//! 4. **WORM Immutable Locking**: Every chunk and manifest is locked via `usn-selfprotect::lock_immutable`
//!    (`UF_IMMUTABLE` / `FS_IMMUTABLE_FL` / read-only) so ransomware cannot encrypt or delete snapshots.
//! 5. **Self-Healing Backup Metadata**: Snapshot manifests are additionally protected with `usn-storage`
//!    Reed-Solomon SIMD parity against bad sectors on the backup drive itself.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use usn_crypto::{
    blake3_hex, open_symmetric, seal_symmetric, CryptoTier, HybridSignature, HybridSigningKeypair,
    HybridVerifyKey, SealedBox,
};
use usn_selfprotect::{lock_immutable, unlock_immutable, LockStrength};
use usn_storage::{protect_file, verify_and_heal, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS};
use walkdir::WalkDir;

pub const BACKUP_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Crypto error: {0}")]
    Crypto(#[from] usn_crypto::CryptoError),
    #[error("Self-protect error: {0}")]
    SelfProtect(#[from] usn_selfprotect::SelfProtectError),
    #[error("Storage FEC error: {0}")]
    Storage(#[from] usn_storage::StorageError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Snapshot not found: {0}")]
    SnapshotNotFound(String),
    #[error("Backup integrity/signature check failed: {0}")]
    IntegrityFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSnapshotEntry {
    pub relative_path: String,
    pub size: u64,
    pub file_blake3: String,
    pub chunk_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub label: String,
    pub source_root: String,
    pub created_at: DateTime<Utc>,
    pub crypto_tier: CryptoTier,
    pub files: Vec<FileSnapshotEntry>,
    pub total_bytes: u64,
    pub new_chunks_written: usize,
    pub deduplicated_chunks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSnapshot {
    pub manifest: SnapshotManifest,
    pub verify_key: HybridVerifyKey,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSummary {
    pub snapshot_id: String,
    pub files_backed_up: usize,
    pub total_bytes: u64,
    pub new_chunks_written: usize,
    pub deduplicated_chunks: usize,
    pub lock_strength: LockStrength,
    pub reed_solomon_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub snapshot_id: String,
    pub destination: String,
    pub files_restored: usize,
    pub bytes_restored: u64,
    pub pqc_signature_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffsiteSyncReport {
    pub offsite_root: String,
    pub snapshots_synced: usize,
    pub chunks_synced: usize,
    pub chunks_already_present: usize,
    pub append_only_enforced: bool,
    pub offsite_lock_strength: LockStrength,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirgapBundle {
    pub version: u32,
    pub exported_at: DateTime<Utc>,
    pub snapshot: SignedSnapshot,
    pub encrypted_chunks: Vec<(String, Vec<u8>)>,
    pub bundle_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirgapExportReport {
    pub bundle_path: String,
    pub snapshot_id: String,
    pub chunks_packed: usize,
    pub bundle_blake3: String,
    pub reed_solomon_protected: bool,
}

pub struct ImmutableBackupVault {
    vault_root: PathBuf,
    master_key: [u8; 32],
    tier: CryptoTier,
}

impl ImmutableBackupVault {
    pub fn open(
        vault_root: impl AsRef<Path>,
        master_key: [u8; 32],
        tier: CryptoTier,
    ) -> Result<Self, BackupError> {
        let root = vault_root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("chunks"))?;
        fs::create_dir_all(root.join("snapshots"))?;
        Ok(Self {
            vault_root: root,
            master_key,
            tier,
        })
    }

    fn chunk_path(&self, chunk_hash: &str) -> PathBuf {
        self.vault_root.join("chunks").join(format!("{chunk_hash}.chunk"))
    }

    fn snapshot_path(&self, snapshot_id: &str) -> PathBuf {
        self.vault_root
            .join("snapshots")
            .join(format!("{snapshot_id}.snap.json"))
    }

    /// Create a deduplicated, encrypted, PQC-signed, WORM-locked, Reed-Solomon-protected snapshot.
    pub fn create_snapshot(
        &self,
        source_dir: &Path,
        label: &str,
        signer: &HybridSigningKeypair,
    ) -> Result<BackupSummary, BackupError> {
        let mut files = Vec::new();
        let mut total_bytes = 0u64;
        let mut new_chunks_written = 0usize;
        let mut deduplicated_chunks = 0usize;
        let mut strongest_lock = LockStrength::ReadOnlyFallback;

        for entry in WalkDir::new(source_dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let full = entry.path();
            let rel = full
                .strip_prefix(source_dir)
                .unwrap_or(full)
                .to_string_lossy()
                .to_string();

            // Skip internal parity/trap metadata
            if rel.ends_with(".usn.fec") || rel.contains(".usn_hwn_traps.json") {
                continue;
            }

            // Streaming 64KB chunk reader: constant <1MB RAM even for 100GB AI models / DB dumps!
            let file_size = fs::metadata(full)?.len();
            let mut reader = BufReader::with_capacity(BACKUP_CHUNK_SIZE, File::open(full)?);
            let mut file_hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; BACKUP_CHUNK_SIZE];
            let mut chunk_hashes = Vec::new();
            let mut read_any = false;

            loop {
                let n = read_full_chunk(&mut reader, &mut buf)?;
                if n == 0 {
                    break;
                }
                read_any = true;
                let chunk = &buf[..n];
                file_hasher.update(chunk);
                let h = blake3_hex(chunk);
                self.store_chunk(
                    &h,
                    chunk,
                    &mut new_chunks_written,
                    &mut deduplicated_chunks,
                    &mut strongest_lock,
                )?;
                chunk_hashes.push(h);
            }

            if !read_any {
                let h = blake3_hex(&[]);
                self.store_chunk(
                    &h,
                    &[],
                    &mut new_chunks_written,
                    &mut deduplicated_chunks,
                    &mut strongest_lock,
                )?;
                chunk_hashes.push(h);
            }

            total_bytes += file_size;
            let file_blake3 = file_hasher.finalize().to_hex().to_string();

            files.push(FileSnapshotEntry {
                relative_path: rel,
                size: file_size,
                file_blake3,
                chunk_hashes,
            });
        }

        let snapshot_id = format!("snap-{}-{}", Utc::now().timestamp_millis(), label.replace(' ', "_"));
        let manifest = SnapshotManifest {
            snapshot_id: snapshot_id.clone(),
            label: label.to_string(),
            source_root: source_dir.display().to_string(),
            created_at: Utc::now(),
            crypto_tier: self.tier,
            files,
            total_bytes,
            new_chunks_written,
            deduplicated_chunks,
        };

        let canonical = serde_json::to_vec(&manifest)?;
        let signature = signer.sign(&canonical)?;
        let signed = SignedSnapshot {
            manifest,
            verify_key: signer.public.clone(),
            signature,
        };

        let snap_path = self.snapshot_path(&snapshot_id);
        fs::write(&snap_path, serde_json::to_vec_pretty(&signed)?)?;

        // Protect snapshot manifest with Reed-Solomon SIMD parity (survives backup drive bad sectors!)
        let (fec_path, _) = protect_file(&snap_path, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS)?;
        let snap_lock = lock_immutable(&snap_path)?;
        let _ = lock_immutable(&fec_path)?;
        if snap_lock == LockStrength::OsKernelImmutable {
            strongest_lock = LockStrength::OsKernelImmutable;
        }

        Ok(BackupSummary {
            snapshot_id,
            files_backed_up: signed.manifest.files.len(),
            total_bytes,
            new_chunks_written,
            deduplicated_chunks,
            lock_strength: strongest_lock,
            reed_solomon_protected: true,
        })
    }

    fn store_chunk(
        &self,
        chunk_hash: &str,
        plaintext: &[u8],
        new_written: &mut usize,
        deduped: &mut usize,
        lock_strength: &mut LockStrength,
    ) -> Result<(), BackupError> {
        let path = self.chunk_path(chunk_hash);
        if path.exists() {
            *deduped += 1;
            return Ok(());
        }
        let aad = format!("usulnyuk-backup-chunk:{chunk_hash}");
        let sealed = seal_symmetric(self.tier, &self.master_key, plaintext, aad.as_bytes())?;
        fs::write(&path, serde_json::to_vec(&sealed)?)?;
        let ls = lock_immutable(&path)?;
        if ls == LockStrength::OsKernelImmutable {
            *lock_strength = LockStrength::OsKernelImmutable;
        }
        *new_written += 1;
        Ok(())
    }

    /// Load & verify a signed snapshot (auto-healing manifest via Reed-Solomon if corrupted!).
    pub fn load_verified_snapshot(&self, snapshot_id: &str) -> Result<SignedSnapshot, BackupError> {
        self.load_verified_snapshot_pinned(snapshot_id, None)
    }

    /// Strictly load & verify a signed snapshot against an EXTERNALLY PINNED trusted root key.
    pub fn load_verified_snapshot_pinned(
        &self,
        snapshot_id: &str,
        trusted_key: Option<&HybridVerifyKey>,
    ) -> Result<SignedSnapshot, BackupError> {
        let snap_path = self.snapshot_path(snapshot_id);
        if !snap_path.exists() {
            return Err(BackupError::SnapshotNotFound(snapshot_id.to_string()));
        }

        // Check Reed-Solomon health on manifest first; self-heal if damaged by bad sector
        if let Ok(scrub) = verify_and_heal(&snap_path, false) {
            if !scrub.intact {
                unlock_immutable(&snap_path)?;
                let _ = verify_and_heal(&snap_path, true)?;
                let _ = lock_immutable(&snap_path)?;
            }
        }

        let signed: SignedSnapshot = serde_json::from_slice(&fs::read(&snap_path)?)?;
        let verify_with = if let Some(pinned) = trusted_key {
            if !signed.verify_key.matches_pinned(pinned) {
                return Err(BackupError::IntegrityFailed(
                    "KEY SUBSTITUTION ATTACK: snapshot verify_key does not match pinned trusted key".into(),
                ));
            }
            pinned
        } else {
            &signed.verify_key
        };

        let canonical = serde_json::to_vec(&signed.manifest)?;
        verify_with
            .verify(&canonical, &signed.signature)
            .map_err(|_| {
                BackupError::IntegrityFailed(
                    "Post-Quantum Hybrid signature (Ed25519+ML-DSA-65) on snapshot failed!".into(),
                )
            })?;
        Ok(signed)
    }

    /// Verify PQC signature + every encrypted chunk's AEAD tag and BLAKE3 hash.
    pub fn verify_snapshot(&self, snapshot_id: &str) -> Result<usize, BackupError> {
        let signed = self.load_verified_snapshot(snapshot_id)?;
        let mut verified_chunks = 0usize;
        for f in &signed.manifest.files {
            for ch in &f.chunk_hashes {
                let raw = self.read_chunk(ch)?;
                if blake3_hex(&raw) != *ch {
                    return Err(BackupError::IntegrityFailed(format!(
                        "Chunk hash mismatch for {ch}"
                    )));
                }
                verified_chunks += 1;
            }
        }
        Ok(verified_chunks)
    }

    /// Point-in-time lossless restore to `dest_dir` after full PQC + BLAKE3 + Zip-Slip path containment checks.
    pub fn restore_snapshot(
        &self,
        snapshot_id: &str,
        dest_dir: &Path,
    ) -> Result<RestoreSummary, BackupError> {
        self.restore_snapshot_pinned(snapshot_id, dest_dir, None)
    }

    pub fn restore_snapshot_pinned(
        &self,
        snapshot_id: &str,
        dest_dir: &Path,
        trusted_key: Option<&HybridVerifyKey>,
    ) -> Result<RestoreSummary, BackupError> {
        let signed = self.load_verified_snapshot_pinned(snapshot_id, trusted_key)?;
        fs::create_dir_all(dest_dir)?;

        let mut files_restored = 0usize;
        let mut bytes_restored = 0u64;

        for f in &signed.manifest.files {
            // CRITICAL Zip-Slip / Path Traversal defense: strictly validate relative_path
            let safe_rel = validate_safe_relative_path(&f.relative_path)?;

            let out_path = dest_dir.join(&safe_rel);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
                // Reject symlink directory escape if parent already existed as a symlink
                if fs::symlink_metadata(parent)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return Err(BackupError::IntegrityFailed(format!(
                        "Refusing to restore through symlink directory: {}",
                        parent.display()
                    )));
                }
            }

            // Streaming 64KB chunk restore to atomic temp file (constant RAM even for 100GB files!)
            let tmp_path = out_path.with_extension("usn.restore.tmp");
            let mut writer = BufWriter::with_capacity(BACKUP_CHUNK_SIZE, File::create(&tmp_path)?);
            let mut file_hasher = blake3::Hasher::new();
            let mut written_len = 0u64;

            for ch in &f.chunk_hashes {
                let raw = self.read_chunk(ch)?;
                if blake3_hex(&raw) != *ch {
                    drop(writer);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(BackupError::IntegrityFailed(format!(
                        "Corrupted chunk {ch} while restoring {}",
                        f.relative_path
                    )));
                }
                file_hasher.update(&raw);
                writer.write_all(&raw)?;
                written_len += raw.len() as u64;
            }
            writer.flush()?;
            drop(writer);

            if file_hasher.finalize().to_hex().to_string() != f.file_blake3 {
                let _ = fs::remove_file(&tmp_path);
                return Err(BackupError::IntegrityFailed(format!(
                    "Reassembled file BLAKE3 mismatch for {}",
                    f.relative_path
                )));
            }

            fs::rename(&tmp_path, &out_path)?;
            files_restored += 1;
            bytes_restored += written_len;
        }

        Ok(RestoreSummary {
            snapshot_id: snapshot_id.to_string(),
            destination: dest_dir.display().to_string(),
            files_restored,
            bytes_restored,
            pqc_signature_verified: true,
        })
    }

    fn read_chunk(&self, chunk_hash: &str) -> Result<Vec<u8>, BackupError> {
        let path = self.chunk_path(chunk_hash);
        if !path.exists() {
            return Err(BackupError::IntegrityFailed(format!(
                "Missing chunk file {chunk_hash}"
            )));
        }
        let sealed: SealedBox = serde_json::from_slice(&fs::read(&path)?)?;
        let aad = format!("usulnyuk-backup-chunk:{chunk_hash}");
        let pt = open_symmetric(&sealed, &self.master_key, aad.as_bytes())?;
        Ok(pt.to_vec())
    }

    /// List all stored snapshot IDs.
    pub fn list_snapshots(&self) -> Result<Vec<String>, BackupError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.vault_root.join("snapshots"))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(id) = name.strip_suffix(".snap.json") {
                out.push(id.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Authorized vault cleanup helper (unlocks WORM files before removing temp test vaults).
    pub fn unlock_all_for_cleanup(&self) -> Result<(), BackupError> {
        for entry in WalkDir::new(&self.vault_root)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let _ = unlock_immutable(entry.path());
        }
        Ok(())
    }

    /// Append-only 3-2-1 offsite mirror: copies ONLY missing encrypted chunks and PQC-signed
    /// snapshots to an offsite mount (USB/NAS/secondary disk) and WORM-locks every replica.
    /// Existing offsite snapshots are NEVER modified or deleted.
    pub fn sync_to_offsite(&self, offsite_root: &Path) -> Result<OffsiteSyncReport, BackupError> {
        let offsite_chunks = offsite_root.join("chunks");
        let offsite_snaps = offsite_root.join("snapshots");
        fs::create_dir_all(&offsite_chunks)?;
        fs::create_dir_all(&offsite_snaps)?;

        let mut chunks_synced = 0usize;
        let mut chunks_already_present = 0usize;
        let mut snapshots_synced = 0usize;
        let mut strongest_lock = LockStrength::ReadOnlyFallback;

        for entry in fs::read_dir(self.vault_root.join("chunks"))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let dest = offsite_chunks.join(entry.file_name());
            if dest.exists() {
                chunks_already_present += 1;
            } else {
                // Read+write avoids macOS APFS copyfile inheriting UF_IMMUTABLE before lock_immutable
                fs::write(&dest, fs::read(entry.path())?)?;
                let ls = lock_immutable(&dest)?;
                if ls == LockStrength::OsKernelImmutable {
                    strongest_lock = LockStrength::OsKernelImmutable;
                }
                chunks_synced += 1;
            }
        }

        for entry in fs::read_dir(self.vault_root.join("snapshots"))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let dest = offsite_snaps.join(entry.file_name());
            if !dest.exists() {
                fs::write(&dest, fs::read(entry.path())?)?;
                let ls = lock_immutable(&dest)?;
                if ls == LockStrength::OsKernelImmutable {
                    strongest_lock = LockStrength::OsKernelImmutable;
                }
                if entry.file_name().to_string_lossy().ends_with(".snap.json") {
                    snapshots_synced += 1;
                }
            }
        }

        Ok(OffsiteSyncReport {
            offsite_root: offsite_root.display().to_string(),
            snapshots_synced,
            chunks_synced,
            chunks_already_present,
            append_only_enforced: true,
            offsite_lock_strength: strongest_lock,
        })
    }

    /// Export a single self-contained `.usnbak` air-gapped recovery bundle (PQC-signed + Reed-Solomon FEC).
    pub fn export_airgap_bundle(
        &self,
        snapshot_id: &str,
        bundle_path: &Path,
    ) -> Result<AirgapExportReport, BackupError> {
        let signed = self.load_verified_snapshot(snapshot_id)?;
        let mut seen = std::collections::HashSet::new();
        let mut encrypted_chunks = Vec::new();

        for f in &signed.manifest.files {
            for ch in &f.chunk_hashes {
                if seen.insert(ch.clone()) {
                    let raw_sealed = fs::read(self.chunk_path(ch))?;
                    encrypted_chunks.push((ch.clone(), raw_sealed));
                }
            }
        }

        let mut content_hasher = blake3::Hasher::new();
        content_hasher.update(&serde_json::to_vec(&signed)?);
        for (h, bytes) in &encrypted_chunks {
            content_hasher.update(h.as_bytes());
            content_hasher.update(bytes);
        }
        let bundle_blake3 = content_hasher.finalize().to_hex().to_string();
        let chunks_packed = encrypted_chunks.len();

        let bundle = AirgapBundle {
            version: 1,
            exported_at: Utc::now(),
            snapshot: signed,
            encrypted_chunks,
            bundle_blake3: bundle_blake3.clone(),
        };

        if let Some(parent) = bundle_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(bundle_path, serde_json::to_vec(&bundle)?)?;
        let (fec_path, _) = protect_file(bundle_path, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS)?;
        let _ = lock_immutable(bundle_path)?;
        let _ = lock_immutable(&fec_path)?;

        Ok(AirgapExportReport {
            bundle_path: bundle_path.display().to_string(),
            snapshot_id: snapshot_id.to_string(),
            chunks_packed,
            bundle_blake3,
            reed_solomon_protected: true,
        })
    }

    /// Verify and import an air-gapped `.usnbak` bundle into this vault (PQC + BLAKE3 verified).
    pub fn import_airgap_bundle(&self, bundle_path: &Path) -> Result<String, BackupError> {
        self.import_airgap_bundle_pinned(bundle_path, None)
    }

    pub fn import_airgap_bundle_pinned(
        &self,
        bundle_path: &Path,
        trusted_key: Option<&HybridVerifyKey>,
    ) -> Result<String, BackupError> {
        // Self-heal bundle via Reed-Solomon if cold-storage media developed bad sectors!
        if let Ok(scrub) = verify_and_heal(bundle_path, false) {
            if !scrub.intact {
                let _ = unlock_immutable(bundle_path);
                let _ = verify_and_heal(bundle_path, true)?;
                let _ = lock_immutable(bundle_path);
            }
        }

        let bundle: AirgapBundle = serde_json::from_slice(&fs::read(bundle_path)?)?;

        // Verify outer bundle BLAKE3
        let mut content_hasher = blake3::Hasher::new();
        content_hasher.update(&serde_json::to_vec(&bundle.snapshot)?);
        for (h, bytes) in &bundle.encrypted_chunks {
            content_hasher.update(h.as_bytes());
            content_hasher.update(bytes);
        }
        if content_hasher.finalize().to_hex().to_string() != bundle.bundle_blake3 {
            return Err(BackupError::IntegrityFailed(
                "Air-gapped bundle outer BLAKE3 mismatch".into(),
            ));
        }

        // Verify Post-Quantum Hybrid signature (Ed25519 + ML-DSA-65) against pinned key if supplied
        let verify_with = if let Some(pinned) = trusted_key {
            if !bundle.snapshot.verify_key.matches_pinned(pinned) {
                return Err(BackupError::IntegrityFailed(
                    "KEY SUBSTITUTION ATTACK: airgap bundle key does not match pinned trusted root key".into(),
                ));
            }
            pinned
        } else {
            &bundle.snapshot.verify_key
        };

        let canonical = serde_json::to_vec(&bundle.snapshot.manifest)?;
        verify_with
            .verify(&canonical, &bundle.snapshot.signature)
            .map_err(|_| {
                BackupError::IntegrityFailed(
                    "Air-gapped bundle Post-Quantum Hybrid signature invalid".into(),
                )
            })?;

        // Validate every manifest path BEFORE importing any chunks
        for f in &bundle.snapshot.manifest.files {
            validate_safe_relative_path(&f.relative_path)?;
        }

        for (ch, raw_sealed) in &bundle.encrypted_chunks {
            let dest = self.chunk_path(ch);
            if !dest.exists() {
                fs::write(&dest, raw_sealed)?;
                let _ = lock_immutable(&dest)?;
            }
        }

        let snap_id = bundle.snapshot.manifest.snapshot_id.clone();
        let snap_dest = self.snapshot_path(&snap_id);
        if !snap_dest.exists() {
            fs::write(&snap_dest, serde_json::to_vec_pretty(&bundle.snapshot)?)?;
            let (fec, _) = protect_file(&snap_dest, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS)?;
            let _ = lock_immutable(&snap_dest)?;
            let _ = lock_immutable(&fec)?;
        }

        Ok(snap_id)
    }

    /// Get or create a unique random 32-byte Argon2id salt stored inside this vault (WORM-locked).
    /// Eliminates global hardcoded salts against rainbow/precomputation attacks.
    pub fn vault_salt(vault_root: &Path) -> Result<[u8; 32], BackupError> {
        fs::create_dir_all(vault_root)?;
        let salt_path = vault_root.join(".usn_vault_salt.bin");
        if salt_path.exists() {
            let bytes = fs::read(&salt_path)?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                BackupError::IntegrityFailed("Invalid vault salt length (expected 32 bytes)".into())
            })?;
            return Ok(arr);
        }
        let mut salt = [0u8; 32];
        use usn_crypto::{EntropyProvider, OsEntropyProvider};
        OsEntropyProvider.fill_bytes(&mut salt);
        fs::write(&salt_path, salt)?;
        let _ = lock_immutable(&salt_path);
        Ok(salt)
    }
}

/// Read up to `buf.len()` bytes cleanly across short reads (stops only on EOF or full buffer).
fn read_full_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Strictly reject absolute paths, `..` parent traversal, Windows drive prefixes, or NUL bytes (Zip-Slip guard).
pub fn validate_safe_relative_path(raw: &str) -> Result<PathBuf, BackupError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(BackupError::IntegrityFailed(
            "Invalid empty or NUL-containing path in backup manifest".into(),
        ));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(BackupError::IntegrityFailed(format!(
            "PATH TRAVERSAL BLOCKED: absolute path `{raw}` forbidden in backup restore"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BackupError::IntegrityFailed(format!(
                    "PATH TRAVERSAL BLOCKED: illegal path component in `{raw}`"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(BackupError::IntegrityFailed(format!(
            "PATH TRAVERSAL BLOCKED: empty normalized path `{raw}`"
        )));
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worm_dedup_pqc_backup_survives_ransomware_delete_and_restores_exact() {
        let base = std::env::temp_dir().join(format!("usn_backup_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("prod_data");
        let vault_dir = base.join("worm_vault");
        let restore_dir = base.join("restored");
        fs::create_dir_all(src.join("nested")).unwrap();

        fs::write(src.join("app.conf"), b"mode=production\nport=443\n").unwrap();
        fs::write(src.join("nested/db.sql"), vec![0x42u8; 100_000]).unwrap();

        let signer = HybridSigningKeypair::generate().unwrap();
        let vault =
            ImmutableBackupVault::open(&vault_dir, [0x99u8; 32], CryptoTier::StandardAes).unwrap();

        // Snapshot 1
        let s1 = vault.create_snapshot(&src, "daily", &signer).unwrap();
        assert_eq!(s1.files_backed_up, 2);
        assert!(s1.new_chunks_written >= 3);
        assert!(s1.reed_solomon_protected);

        // Snapshot 2 (unchanged files -> 100% deduplicated!)
        let s2 = vault.create_snapshot(&src, "hourly", &signer).unwrap();
        assert_eq!(s2.new_chunks_written, 0);
        assert_eq!(s2.deduplicated_chunks, s1.new_chunks_written);

        // Simulated ransomware attempts to overwrite the snapshot manifest -> OS blocks it!
        let snap_file = vault_dir
            .join("snapshots")
            .join(format!("{}.snap.json", s1.snapshot_id));
        assert!(fs::write(&snap_file, b"RANSOMWARE_WIPED").is_err());

        // Simulated total destruction of live production directory
        fs::remove_dir_all(&src).unwrap();

        // Verify & restore from immutable PQC-signed vault
        let verified = vault.verify_snapshot(&s1.snapshot_id).unwrap();
        assert!(verified >= 3);
        let res = vault.restore_snapshot(&s1.snapshot_id, &restore_dir).unwrap();
        assert!(res.pqc_signature_verified);
        assert_eq!(res.files_restored, 2);
        assert_eq!(
            fs::read(restore_dir.join("app.conf")).unwrap(),
            b"mode=production\nport=443\n"
        );
        assert_eq!(
            fs::read(restore_dir.join("nested/db.sql")).unwrap(),
            vec![0x42u8; 100_000]
        );

        vault.unlock_all_for_cleanup().unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn offsite_append_only_sync_and_airgap_bundle_roundtrip() {
        let base = std::env::temp_dir().join(format!("usn_offsite_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("srv_data");
        let primary_vault_dir = base.join("primary_vault");
        let offsite_dir = base.join("offsite_usb");
        let recovery_vault_dir = base.join("clean_recovery_host_vault");
        let bundle_file = base.join("cold_storage").join("disaster.usnbak");
        let restored_dir = base.join("restored");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("secret.cfg"), b"zero_trust=true\n").unwrap();

        let key = [0x66u8; 32];
        let signer = HybridSigningKeypair::generate().unwrap();
        let primary = ImmutableBackupVault::open(&primary_vault_dir, key, CryptoTier::LightChaCha).unwrap();
        let snap = primary.create_snapshot(&src, "gold", &signer).unwrap();

        // 1. Append-only offsite sync
        let sync = primary.sync_to_offsite(&offsite_dir).unwrap();
        assert_eq!(sync.snapshots_synced, 1);
        assert!(sync.chunks_synced >= 1);
        assert!(sync.append_only_enforced);

        // 2. Single-file air-gap bundle export + import onto a brand new clean host vault
        let exp = primary.export_airgap_bundle(&snap.snapshot_id, &bundle_file).unwrap();
        assert!(exp.reed_solomon_protected);

        let clean_host =
            ImmutableBackupVault::open(&recovery_vault_dir, key, CryptoTier::LightChaCha).unwrap();
        let imported_id = clean_host.import_airgap_bundle(&bundle_file).unwrap();
        assert_eq!(imported_id, snap.snapshot_id);

        let rest = clean_host.restore_snapshot(&imported_id, &restored_dir).unwrap();
        assert!(rest.pqc_signature_verified);
        assert_eq!(fs::read(restored_dir.join("secret.cfg")).unwrap(), b"zero_trust=true\n");

        // Unlock all WORM files for temp cleanup
        primary.unlock_all_for_cleanup().unwrap();
        clean_host.unlock_all_for_cleanup().unwrap();
        let offsite_v = ImmutableBackupVault::open(&offsite_dir, key, CryptoTier::LightChaCha).unwrap();
        offsite_v.unlock_all_for_cleanup().unwrap();
        let _ = unlock_immutable(&bundle_file);
        let _ = unlock_immutable(&usn_storage::sidecar_path_for(&bundle_file));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn redteam_zip_slip_path_traversal_and_key_substitution_blocked() {
        // 1. Zip-Slip / Path traversal checks
        assert!(validate_safe_relative_path("../../etc/cron.d/pwn").is_err());
        assert!(validate_safe_relative_path("/etc/passwd").is_err());
        assert!(validate_safe_relative_path("subdir/../../../escape").is_err());
        assert!(validate_safe_relative_path("safe/nested/config.toml").is_ok());

        // 2. Pinned key blocks forged backup signed by attacker's own keypair
        let base = std::env::temp_dir().join(format!("usn_bk_keysub_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let vault_dir = base.join("vault");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"ok").unwrap();

        let real_root = HybridSigningKeypair::generate().unwrap();
        let attacker_root = HybridSigningKeypair::generate().unwrap();
        let v = ImmutableBackupVault::open(&vault_dir, [0x11u8; 32], CryptoTier::StandardAes).unwrap();
        let forged = v.create_snapshot(&src, "forged", &attacker_root).unwrap();

        assert!(v
            .load_verified_snapshot_pinned(&forged.snapshot_id, Some(&real_root.public))
            .is_err());

        // 3. Per-vault random salt is persistent and 32 bytes
        let s1 = ImmutableBackupVault::vault_salt(&vault_dir).unwrap();
        let s2 = ImmutableBackupVault::vault_salt(&vault_dir).unwrap();
        assert_eq!(s1, s2);
        assert_ne!(s1, [0u8; 32]);

        v.unlock_all_for_cleanup().unwrap();
        let _ = fs::remove_dir_all(&base);
    }
}
