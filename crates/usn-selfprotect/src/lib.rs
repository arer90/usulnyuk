//! Usulnyuk Self-Protection & Anti-Tamper Engine (`usn-selfprotect`)
//!
//! Protects `usn` itself, its rules, configs, and backup vaults against ransomware,
//! rootkits, and hijacked AI agents attempting to kill, patch, or delete the defender:
//!
//! 1. **Self-Attestation**: BLAKE3 + Post-Quantum Hybrid (`Ed25519 + ML-DSA-65`) attestation of
//!    the running binary (`current_exe`) and critical manifests.
//! 2. **Anti-Debug & Memory Dump Hardening**: Disables core dumps (`RLIMIT_CORE=0`), sets
//!    `PR_SET_DUMPABLE=0` (Linux) / optional `PT_DENY_ATTACH` (macOS) to block memory key extraction.
//! 3. **OS-Level Immutable Locking (WORM)**:
//!    - macOS: `chflags(UF_IMMUTABLE)` (blocks overwrite & delete even without root!)
//!    - Linux: read-only `0444` + `FS_IOC_SETFLAGS (FS_IMMUTABLE_FL)` when privileged
//!    - Windows: read-only attribute (plus ACL deny in Phase 3)
//! 4. **Watchdog & Hardened Service Generator**: Produces `systemd` anti-kill watchdog units.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use usn_crypto::{blake3_hex, HybridSignature, HybridSigningKeypair, HybridVerifyKey};
use usn_storage::{protect_file, verify_and_heal, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS};

#[derive(Debug, Error)]
pub enum SelfProtectError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Crypto error: {0}")]
    Crypto(#[from] usn_crypto::CryptoError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Self-integrity violation detected on {path}: {reason}")]
    TamperDetected { path: String, reason: String },
    #[error("OS lock error on {path}: {detail}")]
    LockFailed { path: String, detail: String },
    #[error("Storage FEC error: {0}")]
    Storage(#[from] usn_storage::StorageError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationPayload {
    pub binary_path: String,
    pub binary_size: u64,
    pub binary_blake3: String,
    pub attested_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSelfAttestation {
    pub payload: AttestationPayload,
    pub verify_key: HybridVerifyKey,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningStatus {
    pub core_dumps_disabled: bool,
    pub anti_ptrace_enabled: bool,
    pub exe_path: String,
    pub exe_blake3: String,
    pub platform: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockStrength {
    /// OS kernel immutable flag applied (`UF_IMMUTABLE` on macOS / `FS_IMMUTABLE_FL` on Linux).
    OsKernelImmutable,
    /// POSIX/OS read-only fallback applied (non-privileged Linux/Windows).
    ReadOnlyFallback,
}

/// Disable core dumps (`RLIMIT_CORE = 0`) and enable OS anti-ptrace hardening
/// so intruders cannot dump Usulnyuk's in-memory encryption keys or cloaked secrets.
pub fn harden_process_memory(
    #[allow(unused_variables)] deny_debugger_attach: bool,
) -> Result<HardeningStatus, SelfProtectError> {
    #[allow(unused_mut)]
    let mut core_dumps_disabled = false;
    #[allow(unused_mut)]
    let mut anti_ptrace_enabled = false;

    #[cfg(unix)]
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) == 0 {
            core_dumps_disabled = true;
        }
    }

    #[cfg(target_os = "linux")]
    unsafe {
        if deny_debugger_attach && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 {
            anti_ptrace_enabled = true;
        }
    }

    #[cfg(target_os = "macos")]
    unsafe {
        if deny_debugger_attach {
            // PT_DENY_ATTACH = 31 on macOS XNU
            if libc::ptrace(31, 0, std::ptr::null_mut(), 0) == 0 {
                anti_ptrace_enabled = true;
            }
        }
    }

    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("unknown"));
    let exe_hash = fs::read(&exe)
        .map(|b| blake3_hex(&b))
        .unwrap_or_else(|_| "unreadable".into());

    Ok(HardeningStatus {
        core_dumps_disabled,
        anti_ptrace_enabled,
        exe_path: exe.display().to_string(),
        exe_blake3: exe_hash,
        platform: std::env::consts::OS.to_string(),
    })
}

/// Create a Post-Quantum Hybrid (`Ed25519 + ML-DSA-65`) attestation over a target binary/file.
pub fn attest_file(
    target: &Path,
    signer: &HybridSigningKeypair,
) -> Result<SignedSelfAttestation, SelfProtectError> {
    let bytes = fs::read(target)?;
    let payload = AttestationPayload {
        binary_path: target.display().to_string(),
        binary_size: bytes.len() as u64,
        binary_blake3: blake3_hex(&bytes),
        attested_at: Utc::now(),
    };
    let canonical = serde_json::to_vec(&payload)?;
    let signature = signer.sign(&canonical)?;
    Ok(SignedSelfAttestation {
        payload,
        verify_key: signer.public.clone(),
        signature,
    })
}

/// Verify both the PQC hybrid signature AND live disk BLAKE3 digest of the attested file.
/// WARNING: Prefer `verify_attestation_pinned` in production to prevent key-substitution attacks.
pub fn verify_attestation(att: &SignedSelfAttestation) -> Result<(), SelfProtectError> {
    verify_attestation_pinned(att, &att.verify_key)
}

/// Strictly verify an attestation against an EXTERNALLY PINNED trusted public key
/// (`Ed25519 + ML-DSA-65`), defeating self-signed key-substitution attacks.
pub fn verify_attestation_pinned(
    att: &SignedSelfAttestation,
    trusted_key: &HybridVerifyKey,
) -> Result<(), SelfProtectError> {
    if !att.verify_key.matches_pinned(trusted_key) {
        return Err(SelfProtectError::TamperDetected {
            path: att.payload.binary_path.clone(),
            reason: "KEY SUBSTITUTION ATTACK DETECTED: attestation key does not match pinned trusted root key!".into(),
        });
    }
    let canonical = serde_json::to_vec(&att.payload)?;
    trusted_key
        .verify(&canonical, &att.signature)
        .map_err(|_| SelfProtectError::TamperDetected {
            path: att.payload.binary_path.clone(),
            reason: "Post-quantum hybrid signature (Ed25519+ML-DSA-65) verification failed".into(),
        })?;

    let live_bytes = fs::read(&att.payload.binary_path)?;
    let live_hash = blake3_hex(&live_bytes);
    if live_hash != att.payload.binary_blake3 {
        return Err(SelfProtectError::TamperDetected {
            path: att.payload.binary_path.clone(),
            reason: format!(
                "Live binary/file BLAKE3 mismatch (expected {}, got {})",
                att.payload.binary_blake3, live_hash
            ),
        });
    }
    Ok(())
}

/// Lock a file against modification and deletion (WORM / Anti-Ransomware Self-Protection).
pub fn lock_immutable(path: &Path) -> Result<LockStrength, SelfProtectError> {
    // First remove write permissions at standard OS layer
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms)?;

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|e| {
            SelfProtectError::LockFailed {
                path: path.display().to_string(),
                detail: e.to_string(),
            }
        })?;
        // UF_IMMUTABLE (uchg) works for user-owned files without root and blocks unlink/write!
        let rc = unsafe { libc::chflags(cpath.as_ptr(), libc::UF_IMMUTABLE) };
        if rc == 0 {
            return Ok(LockStrength::OsKernelImmutable);
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // Try Linux FS_IOC_SETFLAGS with FS_IMMUTABLE_FL (0x00000010); requires root/CAP_LINUX_IMMUTABLE
        if let Ok(file) = fs::File::open(path) {
            const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601u32 as libc::Ioctl;
            const FS_IOC_SETFLAGS: libc::Ioctl = 0x4008_6602u32 as libc::Ioctl;
            const FS_IMMUTABLE_FL: libc::c_long = 0x0000_0010;
            let mut flags: libc::c_long = 0;
            let fd = file.as_raw_fd();
            unsafe {
                if libc::ioctl(fd, FS_IOC_GETFLAGS, &mut flags) == 0 {
                    flags |= FS_IMMUTABLE_FL;
                    if libc::ioctl(fd, FS_IOC_SETFLAGS, &mut flags) == 0 {
                        return Ok(LockStrength::OsKernelImmutable);
                    }
                }
            }
        }
    }

    Ok(LockStrength::ReadOnlyFallback)
}

/// Unlock an immutable file (required strictly during authorized rotation/cleanup).
pub fn unlock_immutable(path: &Path) -> Result<(), SelfProtectError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::chflags(cpath.as_ptr(), 0);
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let Ok(file) = fs::File::open(path) {
            const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601u32 as libc::Ioctl;
            const FS_IOC_SETFLAGS: libc::Ioctl = 0x4008_6602u32 as libc::Ioctl;
            const FS_IMMUTABLE_FL: libc::c_long = 0x0000_0010;
            let mut flags: libc::c_long = 0;
            let fd = file.as_raw_fd();
            unsafe {
                if libc::ioctl(fd, FS_IOC_GETFLAGS, &mut flags) == 0 {
                    flags &= !FS_IMMUTABLE_FL;
                    let _ = libc::ioctl(fd, FS_IOC_SETFLAGS, &mut flags);
                }
            }
        }
    }

    if path.exists() {
        let mut perms = fs::metadata(path)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

/// Generate a hardened Linux `systemd` service that runs the `usn guard` daemon on `watch_dir`,
/// keeping its DB, incident log, tripwire registry and quarantine vault in `state_dir`
/// (`USN_HOME`). systemd restarts it 5 s after a crash or `kill -9`.
pub fn generate_systemd_watchdog_unit(bin_path: &str, watch_dir: &str, state_dir: &str) -> String {
    format!(
        r#"[Unit]
Description=Usulnyuk (usn) Ultra-Light SBK+HWN Security Guardian
After=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
Environment=USN_HOME={state_dir}
ExecStart={bin_path} guard --watch {watch_dir} --db {state_dir}/usulnyuk.db --incident-log {state_dir}/incidents.ndjson
Restart=always
RestartSec=5
UMask=0077
# Resource Caps (Zero-Interference for production servers)
CPUQuota=10%
MemoryMax=80M
IOSchedulingClass=idle
Nice=15
# Anti-Tamper Hardening
ProtectSystem=strict
ReadWritePaths={watch_dir} {state_dir}
PrivateTmp=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
"#
    )
}

/// Generate a hardened macOS `launchd` plist (`KeepAlive=true`) so `usn` auto-restarts if killed.
pub fn generate_launchd_watchdog_plist(bin_path: &str, watch_dir: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>xyz.usulnyuk.guardian</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin_path}</string>
        <string>guard</string>
        <string>--watch</string>
        <string>{watch_dir}</string>
    </array>
    <key>KeepAlive</key>
    <true/>
    <key>RunAtLoad</key>
    <true/>
    <key>LowPriorityIO</key>
    <true/>
    <key>Nice</key>
    <integer>10</integer>
</dict>
</plist>
"#
    )
}

// ============================================================================
// Tier-0 Self-Healing Golden Anchor (Self-Survival BEFORE Healing the Host)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenAnchorReport {
    pub anchor_dir: String,
    pub protected_target: String,
    pub golden_copy_path: String,
    pub target_blake3: String,
    pub lock_strength: LockStrength,
    pub reed_solomon_protected: bool,
    pub pqc_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHealOutcome {
    pub target_path: String,
    pub was_tampered_or_missing: bool,
    pub self_healed: bool,
    pub verified_blake3: String,
    pub detail: String,
}

/// Create a WORM-locked, Reed-Solomon-protected, Post-Quantum Hybrid (`Ed25519 + ML-DSA-65`)
/// golden anchor of `target_file` (typically `usn` binary itself or critical security policy).
///
/// Even if an attacker patches, corrupts, or deletes the live binary/config, Usulnyuk can verify
/// the golden anchor via PQC signature, self-heal any bad sectors on the anchor via Reed-Solomon,
/// and restore the live binary/config byte-for-byte!
pub fn seal_golden_anchor(
    target_file: &Path,
    anchor_dir: &Path,
    signer: &HybridSigningKeypair,
) -> Result<GoldenAnchorReport, SelfProtectError> {
    fs::create_dir_all(anchor_dir)?;
    let filename = target_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("usn_protected");
    let golden_copy = anchor_dir.join(format!("{filename}.golden"));
    let att_path = anchor_dir.join(format!("{filename}.attest.json"));

    // Unlock previous anchor if rotating cleanly
    if golden_copy.exists() {
        let _ = unlock_immutable(&golden_copy);
    }
    if att_path.exists() {
        let _ = unlock_immutable(&att_path);
    }

    fs::copy(target_file, &golden_copy)?;

    // Sign both target identity and golden copy via Post-Quantum Hybrid Ed25519 + ML-DSA-65
    let att = attest_file(&golden_copy, signer)?;
    fs::write(&att_path, serde_json::to_vec_pretty(&att)?)?;

    // Protect golden copy & attestation with Reed-Solomon SIMD parity against bad sectors
    let (golden_fec, _) = protect_file(&golden_copy, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS)?;
    let (att_fec, _) = protect_file(&att_path, DEFAULT_DATA_SHARDS, DEFAULT_PARITY_SHARDS)?;

    // Apply OS kernel WORM immutable lock on anchor artifacts
    let ls = lock_immutable(&golden_copy)?;
    let _ = lock_immutable(&att_path)?;
    let _ = lock_immutable(&golden_fec)?;
    let _ = lock_immutable(&att_fec)?;

    Ok(GoldenAnchorReport {
        anchor_dir: anchor_dir.display().to_string(),
        protected_target: target_file.display().to_string(),
        golden_copy_path: golden_copy.display().to_string(),
        target_blake3: att.payload.binary_blake3,
        lock_strength: ls,
        reed_solomon_protected: true,
        pqc_signed: true,
    })
}

/// Verify a live binary/config against its PQC Golden Anchor; if tampered, corrupted, or deleted,
/// automatically self-heal the anchor (if needed via Reed-Solomon) and restore the live target!
pub fn verify_and_self_heal_from_anchor(
    live_target: &Path,
    anchor_dir: &Path,
) -> Result<SelfHealOutcome, SelfProtectError> {
    verify_and_self_heal_from_anchor_pinned(live_target, anchor_dir, None)
}

/// Strict pinned-key version: verifies the anchor against `trusted_key` before self-healing.
pub fn verify_and_self_heal_from_anchor_pinned(
    live_target: &Path,
    anchor_dir: &Path,
    trusted_key: Option<&HybridVerifyKey>,
) -> Result<SelfHealOutcome, SelfProtectError> {
    let filename = live_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("usn_protected");
    let golden_copy = anchor_dir.join(format!("{filename}.golden"));
    let att_path = anchor_dir.join(format!("{filename}.attest.json"));

    // Step 1: Self-heal the attestation & golden copy first if bad sectors touched them
    for protected in [&att_path, &golden_copy] {
        if let Ok(scrub) = verify_and_heal(protected, false) {
            if !scrub.intact {
                unlock_immutable(protected)?;
                let _ = verify_and_heal(protected, true)?;
                let _ = lock_immutable(protected)?;
            }
        }
    }

    // Step 2: Verify PQC Hybrid signature (Ed25519 + ML-DSA-65) against pinned trusted key
    let att: SignedSelfAttestation = serde_json::from_slice(&fs::read(&att_path)?)?;
    if let Some(pinned) = trusted_key {
        verify_attestation_pinned(&att, pinned)?;
    } else {
        verify_attestation(&att)?;
    }
    let trusted_hash = att.payload.binary_blake3.clone();

    // Step 3: Compare live target against trusted PQC-verified hash
    let live_ok = live_target.exists()
        && fs::read(live_target)
            .map(|b| blake3_hex(&b) == trusted_hash)
            .unwrap_or(false);

    if live_ok {
        return Ok(SelfHealOutcome {
            target_path: live_target.display().to_string(),
            was_tampered_or_missing: false,
            self_healed: false,
            verified_blake3: trusted_hash,
            detail: "Live binary/config matches PQC-signed Golden Anchor (100% intact)".into(),
        });
    }

    // Step 4: Live binary/config was patched, encrypted, or deleted -> Self-Heal immediately!
    if live_target.exists() {
        let _ = unlock_immutable(live_target);
    }
    if let Some(parent) = live_target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = live_target.with_extension("usn.selfheal.tmp");
    // Read bytes + write fresh file (avoids macOS clonefile inheriting UF_IMMUTABLE onto tmp)
    let golden_bytes = fs::read(&golden_copy)?;
    fs::write(&tmp, &golden_bytes)?;
    // Preserve executable bit on Unix if target looks like a binary
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&golden_copy) {
            let mode = meta.permissions().mode() | 0o200;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }
    }
    fs::rename(&tmp, live_target)?;

    // Confirm restored hash matches PQC anchor
    let restored_hash = blake3_hex(&fs::read(live_target)?);
    if restored_hash != trusted_hash {
        return Err(SelfProtectError::TamperDetected {
            path: live_target.display().to_string(),
            reason: "Post-heal verification hash mismatch".into(),
        });
    }

    Ok(SelfHealOutcome {
        target_path: live_target.display().to_string(),
        was_tampered_or_missing: true,
        self_healed: true,
        verified_blake3: restored_hash,
        detail: "TAMPER/DELETE DETECTED -> Self-healed live target from PQC-verified WORM Golden Anchor!".into(),
    })
}

/// Authorized cleanup helper for anchor directories in tests/rotation.
pub fn unlock_anchor_dir(anchor_dir: &Path) -> Result<(), SelfProtectError> {
    if !anchor_dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(anchor_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let _ = unlock_immutable(&entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_attestation_detects_single_byte_tampering() {
        let dir = std::env::temp_dir().join(format!("usn_sp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bin = dir.join("fake_usn_bin");
        fs::write(&bin, b"USN-ELF-BINARY-PAYLOAD-V1").unwrap();

        let signer = HybridSigningKeypair::generate().unwrap();
        let att = attest_file(&bin, &signer).unwrap();
        verify_attestation(&att).unwrap();

        // Attacker patches 1 byte
        fs::write(&bin, b"USN-ELF-BINARY-PAYLOAD-V2").unwrap();
        assert!(verify_attestation(&att).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn immutable_lock_blocks_ransomware_overwrite_and_delete() {
        let dir = std::env::temp_dir().join(format!("usn_imm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("protected_vault_chunk.usn");
        fs::write(&target, b"CRITICAL_IMMUTABLE_DATA").unwrap();

        let strength = lock_immutable(&target).unwrap();
        // Overwriting must fail!
        assert!(fs::write(&target, b"RANSOMWARE_ENCRYPTED").is_err());

        // On macOS UF_IMMUTABLE, even unlink/remove_file must fail!
        if strength == LockStrength::OsKernelImmutable {
            assert!(fs::remove_file(&target).is_err());
        }

        // Authorized unlock restores cleanup capability
        unlock_immutable(&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"CRITICAL_IMMUTABLE_DATA");
        fs::remove_file(&target).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn golden_anchor_self_heals_tampered_or_deleted_defender_binary() {
        let dir = std::env::temp_dir().join(format!("usn_anchor_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let live_dir = dir.join("bin");
        let anchor_dir = dir.join("anchor");
        fs::create_dir_all(&live_dir).unwrap();

        let live_bin = live_dir.join("usn_sim");
        let original = b"USULNYUK-TRUSTED-BINARY-IMAGE-0123456789".repeat(200);
        fs::write(&live_bin, &original).unwrap();

        let signer = HybridSigningKeypair::generate().unwrap();
        let report = seal_golden_anchor(&live_bin, &anchor_dir, &signer).unwrap();
        assert!(report.pqc_signed);
        assert!(report.reed_solomon_protected);

        // Scenario A: Attacker trojanizes live defender binary
        fs::write(&live_bin, b"MALICIOUS_PATCHED_BINARY").unwrap();
        let healed_a = verify_and_self_heal_from_anchor(&live_bin, &anchor_dir).unwrap();
        assert!(healed_a.was_tampered_or_missing);
        assert!(healed_a.self_healed);
        assert_eq!(fs::read(&live_bin).unwrap(), original);

        // Scenario B: Attacker deletes live defender binary completely
        fs::remove_file(&live_bin).unwrap();
        let healed_b = verify_and_self_heal_from_anchor(&live_bin, &anchor_dir).unwrap();
        assert!(healed_b.was_tampered_or_missing);
        assert!(healed_b.self_healed);
        assert_eq!(fs::read(&live_bin).unwrap(), original);

        unlock_anchor_dir(&anchor_dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redteam_key_substitution_attack_is_blocked_by_pinned_key() {
        let dir = std::env::temp_dir().join(format!("usn_keysub_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bin = dir.join("usn_bin");
        fs::write(&bin, b"MALICIOUS_TROJAN_BIN").unwrap();

        let real_root = HybridSigningKeypair::generate().unwrap();
        let attacker_root = HybridSigningKeypair::generate().unwrap();

        // Attacker signs trojan binary with attacker's OWN keypair and embeds attacker verify_key
        let forged_att = attest_file(&bin, &attacker_root).unwrap();

        // Verifying against the real pinned root key MUST reject!
        let res = verify_attestation_pinned(&forged_att, &real_root.public);
        assert!(res.is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn systemd_unit_runs_the_guard_daemon_with_writable_state() {
        let unit = generate_systemd_watchdog_unit("/usr/local/bin/usn", "/var/www", "/var/lib/usulnyuk");
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/usn guard --watch /var/www --db /var/lib/usulnyuk/usulnyuk.db --incident-log /var/lib/usulnyuk/incidents.ndjson\n"
        ), "{unit}");
        assert!(unit.contains("Environment=USN_HOME=/var/lib/usulnyuk\n"));
        assert!(unit.contains("ReadWritePaths=/var/www /var/lib/usulnyuk\n"));
        assert!(unit.contains("RestartSec=5\n"));
        assert!(!unit.contains("StartLimitIntervalSec=0"));
        assert!(!unit.contains("verify-traps"));
        // Start limits belong to [Unit], not [Service].
        let unit_section = &unit[..unit.find("[Service]").unwrap()];
        assert!(unit_section.contains("StartLimitBurst="));
    }
}
