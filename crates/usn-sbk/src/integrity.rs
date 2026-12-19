//! App integrity baseline: catch installed programs whose files were swapped or injected
//! after a supply-chain compromise (e.g. a launcher whose update server served altered
//! scripts that then pulled down a remote-access tool).
//!
//! `create_baseline` hashes every file under an app folder (streaming BLAKE3), marks code
//! files (executables, libraries, scripts, launcher JS/HTML/ASAR), optionally copies code
//! files to a backup store, and signs the result with a hybrid Ed25519 + ML-DSA-65 key.
//! `verify` re-hashes the folder, checks the baseline signature (against a pinned key when
//! given), and reports modified, added and removed files. `contain` moves tampered or
//! injected code files into the encrypted quarantine vault and restores the original
//! from the backup store when it has the expected hash.

use crate::{QuarantineVault, SbkError};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use usn_crypto::{HybridSignature, HybridSigningKeypair, HybridVerifyKey};
use walkdir::WalkDir;

const CODE_EXT: &[&str] = &[
    "exe", "dll", "sys", "scr", "ocx", "cpl", "msi", "com", "so", "dylib", "node", "bundle", "js", "mjs", "cjs",
    "jsc", "ts", "html", "htm", "asar", "wasm", "ps1", "psm1", "bat", "cmd", "vbs", "py", "pyc", "pyd", "jar",
    "class", "lua", "luac", "sh", "pl", "rb", "php", "dat2",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub size: u64,
    pub blake3: String,
    pub code: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub format: u32,
    pub created: String,
    pub root_hint: String,
    pub excludes: Vec<String>,
    /// Relative path (forward slashes) -> entry.
    pub files: BTreeMap<String, FileEntry>,
    /// Content-addressed copies of code files (`<blake3>` file names), if made.
    pub backup_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBaseline {
    pub baseline: Baseline,
    pub verify_key: HybridVerifyKey,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub path: String,
    pub code: bool,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureState {
    /// Signed by the pinned key you trust.
    ValidPinned,
    /// Signature is valid, but no pinned key was given to prove who signed it.
    ValidUnpinned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrityVerdict {
    Clean,
    /// Only data files changed (saves, configs, caches of non-code types).
    DataChanged,
    /// Code was modified or injected: treat the app as compromised until contained.
    CodeTampered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub root: String,
    pub baseline_created: String,
    pub signature: SignatureState,
    pub verdict: IntegrityVerdict,
    pub files_checked: usize,
    pub modified: Vec<Change>,
    pub added: Vec<Change>,
    pub removed: Vec<Change>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainAction {
    pub path: String,
    pub quarantine_id: Option<String>,
    pub restored: bool,
    pub note: String,
}

fn is_code(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    if CODE_EXT.contains(&ext.as_str()) {
        return true;
    }
    // Extension-less or misnamed executables: check the magic bytes.
    let mut head = [0u8; 4];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok()
        && (head[..2] == *b"MZ" || head == *b"\x7fELF" || head == [0xCF, 0xFA, 0xED, 0xFE] || head == [0xCA, 0xFE, 0xBA, 0xBE])
}

fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut f = fs::File::open(path)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        n += k as u64;
        h.update(&buf[..k]);
    }
    Ok((n, h.finalize().to_hex().to_string()))
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

/// Hash every file under `root` (symlinks not followed), skipping paths that contain any `excludes` entry.
pub fn snapshot(root: &Path, excludes: &[String]) -> Result<BTreeMap<String, FileEntry>, SbkError> {
    let paths: Vec<PathBuf> = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            let r = rel(root, p);
            !excludes.iter().any(|x| !x.is_empty() && r.contains(x.as_str()))
        })
        .collect();
    let entries: Vec<(String, FileEntry)> = paths
        .par_iter()
        .filter_map(|p| {
            let (size, blake3) = hash_file(p).ok()?;
            Some((rel(root, p), FileEntry { size, blake3, code: is_code(p) }))
        })
        .collect();
    Ok(entries.into_iter().collect())
}

fn baseline_message(b: &Baseline) -> Result<Vec<u8>, SbkError> {
    Ok(serde_json::to_vec(b)?)
}

/// Build and sign a baseline. With `backup_dir`, code files are copied there by hash for later restore.
pub fn create_baseline(
    root: &Path,
    excludes: &[String],
    backup_dir: Option<&Path>,
    signer: &HybridSigningKeypair,
) -> Result<SignedBaseline, SbkError> {
    let files = snapshot(root, excludes)?;
    if let Some(dir) = backup_dir {
        fs::create_dir_all(dir)?;
        for (path, e) in files.iter().filter(|(_, e)| e.code) {
            let dst = dir.join(&e.blake3);
            if !dst.exists() {
                fs::copy(root.join(path), &dst)?;
            }
        }
    }
    let baseline = Baseline {
        format: 1,
        created: chrono::Utc::now().to_rfc3339(),
        root_hint: root.display().to_string(),
        excludes: excludes.to_vec(),
        files,
        backup_dir: backup_dir.map(|d| d.display().to_string()),
    };
    let signature = signer.sign(&baseline_message(&baseline)?)?;
    Ok(SignedBaseline { baseline, verify_key: signer.public.clone(), signature })
}

/// Check the baseline signature, then compare `root` with it.
pub fn verify(root: &Path, signed: &SignedBaseline, pinned: Option<&HybridVerifyKey>) -> Result<VerifyReport, SbkError> {
    let key = match pinned {
        Some(p) if !signed.verify_key.matches_pinned(p) => {
            return Err(SbkError::Io(std::io::Error::other("baseline was signed by a different key than the pinned one")));
        }
        Some(p) => p,
        None => &signed.verify_key,
    };
    key.verify(&baseline_message(&signed.baseline)?, &signed.signature)
        .map_err(|_| SbkError::Io(std::io::Error::other("baseline signature is invalid: the baseline itself was altered")))?;

    let now = snapshot(root, &signed.baseline.excludes)?;
    let base = &signed.baseline.files;
    let mut modified = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for (p, e) in &now {
        match base.get(p) {
            Some(b) if b.blake3 == e.blake3 => {}
            Some(b) => modified.push(Change { path: p.clone(), code: e.code || b.code, expected: Some(b.blake3.clone()), actual: Some(e.blake3.clone()) }),
            None => added.push(Change { path: p.clone(), code: e.code, expected: None, actual: Some(e.blake3.clone()) }),
        }
    }
    for (p, b) in base {
        if !now.contains_key(p) {
            removed.push(Change { path: p.clone(), code: b.code, expected: Some(b.blake3.clone()), actual: None });
        }
    }
    let code_hit = modified.iter().chain(&added).chain(&removed).any(|c| c.code);
    let verdict = if code_hit {
        IntegrityVerdict::CodeTampered
    } else if modified.is_empty() && added.is_empty() && removed.is_empty() {
        IntegrityVerdict::Clean
    } else {
        IntegrityVerdict::DataChanged
    };
    Ok(VerifyReport {
        root: root.display().to_string(),
        baseline_created: signed.baseline.created.clone(),
        signature: if pinned.is_some() { SignatureState::ValidPinned } else { SignatureState::ValidUnpinned },
        verdict,
        files_checked: now.len(),
        modified,
        added,
        removed,
    })
}

/// Quarantine modified or injected code files and restore originals from the baseline's backup store.
/// Removed code files are restored too when a backup exists. Data files are left alone.
pub fn contain(root: &Path, signed: &SignedBaseline, report: &VerifyReport, vault: &QuarantineVault) -> Result<Vec<ContainAction>, SbkError> {
    let backup = signed.baseline.backup_dir.as_deref().map(PathBuf::from);
    let restore = |path: &str, expected: &Option<String>| -> bool {
        let (Some(dir), Some(h)) = (&backup, expected) else { return false };
        let src = dir.join(h);
        // Only restore a backup whose content still has the signed hash.
        if !hash_file(&src).is_ok_and(|(_, got)| &got == h) {
            return false;
        }
        let dst = root.join(path);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::copy(&src, &dst).is_ok()
    };
    let mut out = Vec::new();
    for c in report.modified.iter().chain(&report.added).filter(|c| c.code) {
        let target = root.join(&c.path);
        let rec = vault.quarantine_file(&target, "integrity: code file differs from signed baseline")?;
        let restored = restore(&c.path, &c.expected);
        let note = match (c.expected.is_some(), restored) {
            (false, _) => "injected file removed".to_string(),
            (true, true) => "tampered file replaced with the signed original".to_string(),
            (true, false) => "tampered file removed; no verified backup, reinstall the app".to_string(),
        };
        out.push(ContainAction { path: c.path.clone(), quarantine_id: Some(rec.id), restored, note });
    }
    for c in report.removed.iter().filter(|c| c.code) {
        let restored = restore(&c.path, &c.expected);
        let note = if restored { "missing file restored from the signed original" } else { "missing file; no verified backup" };
        out.push(ContainAction { path: c.path.clone(), quarantine_id: None, restored, note: note.into() });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use usn_crypto::CryptoTier;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("usn_integrity_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn app(root: &Path) {
        fs::create_dir_all(root.join("resources/app")).unwrap();
        fs::write(root.join("Launcher.exe"), b"MZ-harmless-launcher").unwrap();
        fs::write(root.join("resources/app/main.js"), b"console.log('launcher ui');").unwrap();
        fs::write(root.join("settings.ini"), b"volume=5").unwrap();
    }

    #[test]
    fn clean_app_verifies_clean_and_data_edits_are_not_code_tampering() {
        let t = tmp("clean");
        let root = t.0.join("App");
        app(&root);
        let signer = HybridSigningKeypair::generate().unwrap();
        let b = create_baseline(&root, &[], None, &signer).unwrap();
        let r = verify(&root, &b, Some(&signer.public)).unwrap();
        assert_eq!(r.verdict, IntegrityVerdict::Clean);
        assert_eq!(r.signature, SignatureState::ValidPinned);
        fs::write(root.join("settings.ini"), b"volume=9").unwrap();
        assert_eq!(verify(&root, &b, None).unwrap().verdict, IntegrityVerdict::DataChanged);
    }

    #[test]
    fn tampered_script_and_injected_dll_are_contained_and_original_restored() {
        let t = tmp("tamper");
        let root = t.0.join("App");
        app(&root);
        let signer = HybridSigningKeypair::generate().unwrap();
        let b = create_baseline(&root, &[], Some(&t.0.join("backup")), &signer).unwrap();

        // Supply-chain style: launcher script altered, an unexpected library dropped beside it,
        // and an injected payload without an extension.
        fs::write(root.join("resources/app/main.js"), b"console.log('altered by attacker');").unwrap();
        fs::write(root.join("version.dll"), b"MZ-harmless-injected").unwrap();
        fs::write(root.join("resources/app/cache01"), b"MZ-harmless-noext").unwrap();

        let r = verify(&root, &b, Some(&signer.public)).unwrap();
        assert_eq!(r.verdict, IntegrityVerdict::CodeTampered);
        assert_eq!(r.modified.len(), 1);
        assert_eq!(r.added.len(), 2);
        assert!(r.added.iter().all(|c| c.code));

        let vault = QuarantineVault::open_with_local_key(t.0.join("vault"), CryptoTier::StandardAes).unwrap();
        let actions = contain(&root, &b, &r, &vault).unwrap();
        assert_eq!(actions.len(), 3);
        assert_eq!(fs::read(root.join("resources/app/main.js")).unwrap(), b"console.log('launcher ui');");
        assert!(!root.join("version.dll").exists());
        assert_eq!(verify(&root, &b, None).unwrap().verdict, IntegrityVerdict::Clean);
    }

    #[test]
    fn altered_baseline_or_foreign_key_is_rejected() {
        let t = tmp("sig");
        let root = t.0.join("App");
        app(&root);
        let signer = HybridSigningKeypair::generate().unwrap();
        let mut b = create_baseline(&root, &[], None, &signer).unwrap();
        // Attacker updates the stored hash to match their altered file.
        b.baseline.files.get_mut("resources/app/main.js").unwrap().blake3 = "00".repeat(32);
        assert!(verify(&root, &b, None).is_err());
        // Attacker re-signs with their own key: caught by the pinned key.
        let attacker = HybridSigningKeypair::generate().unwrap();
        let resigned = create_baseline(&root, &[], None, &attacker).unwrap();
        assert!(verify(&root, &resigned, Some(&signer.public)).is_err());
    }

    #[test]
    fn excludes_skip_volatile_paths() {
        let t = tmp("excl");
        let root = t.0.join("App");
        app(&root);
        fs::create_dir_all(root.join("logs")).unwrap();
        let signer = HybridSigningKeypair::generate().unwrap();
        let b = create_baseline(&root, &["logs/".into()], None, &signer).unwrap();
        fs::write(root.join("logs/today.log"), b"x").unwrap();
        assert_eq!(verify(&root, &b, None).unwrap().verdict, IntegrityVerdict::Clean);
    }
}
