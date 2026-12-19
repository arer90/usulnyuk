//! Self-integrity pin for the usn executable.
//!
//! `usn self pin` records the BLAKE3 hash of the running binary (do it right after a verified
//! install: `gh attestation verify` / SHA256SUMS). The hook and the MCP server re-hash the
//! binary at start-up and report when it no longer matches: a corrupted, patched or swapped
//! copy, or an upgrade nobody re-pinned.
//!
//! Limits, stated plainly: a binary that was replaced wholesale by an attacker can skip this
//! check. The pin catches partial tampering and silent replacement by a different build when
//! the check runs from a known-good copy (`usn self verify` from the release you trust), and it
//! makes an unexpected change visible on the next agent tool call.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfPin {
    pub exe: String,
    pub version: String,
    pub size: u64,
    pub blake3: String,
    pub pinned_at: String,
}

pub fn pin_path() -> Option<PathBuf> {
    usn_sbk::tripwire::usn_home().map(|h| h.join("self.pin.json"))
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

pub fn current() -> anyhow::Result<SelfPin> {
    let exe = std::env::current_exe()?;
    let (size, blake3) = hash_file(&exe)?;
    Ok(SelfPin {
        exe: exe.display().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        size,
        blake3,
        pinned_at: chrono::Utc::now().to_rfc3339(),
    })
}

pub fn pin(path: &Path) -> anyhow::Result<SelfPin> {
    let p = current()?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, serde_json::to_vec_pretty(&p)?)?;
    Ok(p)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelfState {
    NotPinned,
    Match,
    Mismatch,
}

/// Compare the running binary with the pin. `Err` = the binary could not be read.
pub fn verify(path: &Path) -> anyhow::Result<(SelfState, Option<String>)> {
    let Ok(raw) = fs::read(path) else {
        return Ok((SelfState::NotPinned, None));
    };
    let pinned: SelfPin = serde_json::from_slice(&raw).map_err(|e| anyhow::anyhow!("self pin file is corrupt: {e}"))?;
    let now = current()?;
    if now.blake3 == pinned.blake3 {
        return Ok((SelfState::Match, None));
    }
    let why = if now.version != pinned.version {
        format!("usn changed from pinned v{} to v{} without a new pin", pinned.version, now.version)
    } else {
        format!("the usn binary ({}) differs from the copy pinned on {}", now.exe, pinned.pinned_at)
    };
    Ok((SelfState::Mismatch, Some(why)))
}

/// What the hook and MCP server report: `None` when pinned and matching or never pinned.
pub fn problem() -> Option<String> {
    let path = pin_path()?;
    match verify(&path) {
        Ok((SelfState::Mismatch, why)) => why,
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    }
}
