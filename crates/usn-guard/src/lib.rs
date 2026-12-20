//! Real-Time Guardian Daemon (`usn-guard`)
//!
//! Combines all defenses into a single ultra-light, Zero-Interference real-time loop:
//! 1. **Self-Protection First**: Hardens process memory (`RLIMIT_CORE=0`, optional anti-ptrace)
//!    and continuously verifies its own binary/anchor before taking action.
//! 2. **Real-Time HWN Canary & Ransomware Guard**: OS-native filesystem watcher (`kqueue` / `inotify` /
//!    `ReadDirectoryChangesW`) detects canary touches and high-entropy bursts in milliseconds while
//!    exempting trusted ML checkpoints & game caches (`usn-governor`).
//! 3. **Real-Time SBK On-Write AV & Process Invariant Sweep**: Inspects newly written files for
//!    malware/webshells/malicious `.pt`/`.pkl` models and sweeps live processes for server->shell RCE.
//! 4. **NDJSON Incident Telemetry**: Streams structured events for Hermes Agent / MCP triage.

use chrono::{DateTime, Utc};
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};
use usn_db::UsnDatabase;
use usn_governor::WorkloadGovernor;
use usn_hwn::{shannon_entropy, verify_traps, RansomwareDetector};
use usn_lowlevel::apply_low_interference_priority;
use usn_sbk::{audit_running_processes, SbkScanner};
use usn_selfprotect::{harden_process_memory, verify_and_self_heal_from_anchor};

pub mod linux_fanotify;
pub mod webhook;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardMode {
    /// Detect and log incidents without freezing processes.
    Monitor,
    /// SIGSTOP-freeze attackers where the writer's PID is known (Linux fanotify);
    /// with plain file events the burst is detected and logged but nothing is frozen.
    Freeze,
    /// Full containment + automatic quarantine of detected malicious files.
    Enforce,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    pub watch_dir: PathBuf,
    pub mode: GuardMode,
    pub deploy_hwn_traps: bool,
    pub self_anchor_dir: Option<PathBuf>,
    pub self_target_file: Option<PathBuf>,
    pub incident_log: Option<PathBuf>,
    /// Optional embedded SQLite DB path for automatic incident persistence (queryable by Hermes MCP).
    #[serde(default)]
    pub db_path: Option<PathBuf>,
    /// Opt-in emergency alert webhook (default `None` -> strict zero-telemetry).
    #[serde(default)]
    pub alert_webhook: Option<webhook::WebhookConfig>,
    pub deny_debugger_attach: bool,
    /// Where `Enforce` mode moves high-confidence threats (encrypted, 1-click rollback).
    /// Default: `<watch_dir>/.usn_quarantine`.
    #[serde(default)]
    pub quarantine_dir: Option<PathBuf>,
    /// Optional finite duration (None = run indefinitely as a server daemon).
    pub duration: Option<Duration>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardIncident {
    pub timestamp: DateTime<Utc>,
    pub engine: String,
    pub severity: String,
    pub code: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardRunSummary {
    pub watch_dir: String,
    pub mode: GuardMode,
    pub self_hardened: bool,
    pub self_heals_performed: usize,
    pub fs_events_processed: usize,
    pub incidents: Vec<GuardIncident>,
}

/// Start the real-time Usulnyuk Guardian daemon.
pub fn run_guard(cfg: GuardConfig) -> anyhow::Result<GuardRunSummary> {
    // STEP 0 (MOST CRITICAL): Protect Ourselves First & Apply Real OS CPU/Disk I/O Throttling!
    let harden = harden_process_memory(cfg.deny_debugger_attach)?;
    let _prio = apply_low_interference_priority(10);
    let mut self_heals_performed = 0usize;
    let mut incidents = Vec::new();
    let db_conn = cfg
        .db_path
        .as_deref()
        .and_then(|p| UsnDatabase::open(p).ok());

    if let (Some(target), Some(anchor)) = (&cfg.self_target_file, &cfg.self_anchor_dir) {
        if let Ok(outcome) = verify_and_self_heal_from_anchor(target, anchor) {
            if outcome.was_tampered_or_missing {
                self_heals_performed += 1;
                record_incident(
                    &cfg.incident_log,
                    db_conn.as_ref(),
                    cfg.alert_webhook.as_ref(),
                    &mut incidents,
                    GuardIncident {
                        timestamp: Utc::now(),
                        engine: "SELF-PROTECT".into(),
                        severity: "CRITICAL".into(),
                        code: "SELF_TAMPER_HEALED".into(),
                        target: outcome.target_path,
                        detail: outcome.detail,
                    },
                );
            }
        }
    }

    fs::create_dir_all(&cfg.watch_dir)?;
    let mut dynamic_trap_names: HashSet<String> = HashSet::new();
    if cfg.deploy_hwn_traps {
        let manifest = usn_hwn::deploy_traps_registered(&cfg.watch_dir)?;
        for t in manifest.traps {
            if let Some(name) = Path::new(&t.path).file_name().and_then(|s| s.to_str()) {
                dynamic_trap_names.insert(name.to_string());
            }
        }
    }

    // Set up OS-native real-time filesystem watcher
    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = RecommendedWatcher::new(tx, Config::default())?;
    watcher.watch(&cfg.watch_dir, RecursiveMode::Recursive)?;

    let scanner = SbkScanner::new();
    let mut ransom_detector = RansomwareDetector::new(Duration::from_secs(2), 4, 7.35);
    let mut governor = WorkloadGovernor::new();

    let started = Instant::now();
    let mut last_periodic = Instant::now();
    let mut sweep_interval = Duration::from_secs(5);
    let mut fs_events_processed = 0usize;
    let mut large_seen = LargeSeen::new();

    loop {
        if let Some(limit) = cfg.duration {
            if started.elapsed() >= limit {
                // Final trap verification sweep before graceful exit so coalesced OS events never slip past
                if cfg.deploy_hwn_traps {
                    if let Ok(alerts) = verify_traps(&cfg.watch_dir) {
                        for a in alerts {
                            record_incident(
                                &cfg.incident_log,
                                db_conn.as_ref(),
                                cfg.alert_webhook.as_ref(),
                                &mut incidents,
                                GuardIncident {
                                    timestamp: a.detected_at,
                                    engine: "HWN".into(),
                                    severity: "CRITICAL".into(),
                                    code: "HWN_CANARY_TRIPPED".into(),
                                    target: a.path,
                                    detail: format!("{} ({})", a.status, a.watermark),
                                },
                            );
                        }
                    }
                }
                break;
            }
        }

        // Event-driven wait (zero busy-spin): wakes immediately on OS kqueue/inotify event
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(event)) => {
                fs_events_processed += 1;
                for path in event.paths {
                    handle_fs_event(
                        &cfg,
                        db_conn.as_ref(),
                        &dynamic_trap_names,
                        &path,
                        &scanner,
                        &mut ransom_detector,
                        &mut incidents,
                        &mut large_seen,
                    );
                }
            }
            Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Only evaluate governor & periodic sweeps when sweep_interval elapses (keeps idle CPU < 1%!)
        if last_periodic.elapsed() >= sweep_interval {
            last_periodic = Instant::now();

            let budget = governor.assess();
            sweep_interval = if budget.allow_heavy_av_scan {
                Duration::from_secs(5)
            } else {
                // Game / AI Training / Server Peak: stretch sweep interval to stay completely invisible
                Duration::from_secs(15)
            };

            // 1. Re-verify self integrity against PQC Golden Anchor!
            if let (Some(target), Some(anchor)) = (&cfg.self_target_file, &cfg.self_anchor_dir) {
                if let Ok(outcome) = verify_and_self_heal_from_anchor(target, anchor) {
                    if outcome.was_tampered_or_missing {
                        self_heals_performed += 1;
                        record_incident(
                            &cfg.incident_log,
                            db_conn.as_ref(),
                            cfg.alert_webhook.as_ref(),
                            &mut incidents,
                            GuardIncident {
                                timestamp: Utc::now(),
                                engine: "SELF-PROTECT".into(),
                                severity: "CRITICAL".into(),
                                code: "SELF_TAMPER_HEALED".into(),
                                target: outcome.target_path,
                                detail: outcome.detail,
                            },
                        );
                    }
                }
            }

            // 2. Verify HWN canaries
            if cfg.deploy_hwn_traps {
                if let Ok(alerts) = verify_traps(&cfg.watch_dir) {
                    for a in alerts {
                        record_incident(
                            &cfg.incident_log,
                            db_conn.as_ref(),
                            cfg.alert_webhook.as_ref(),
                            &mut incidents,
                            GuardIncident {
                                timestamp: a.detected_at,
                                engine: "HWN".into(),
                                severity: "CRITICAL".into(),
                                code: "HWN_CANARY_TRIPPED".into(),
                                target: a.path,
                                detail: format!("{} ({})", a.status, a.watermark),
                            },
                        );
                    }
                }
            }

            // 3. SBK process behavioral invariants (webshell -> shell, /tmp exec)
            for det in audit_running_processes() {
                record_incident(
                    &cfg.incident_log,
                    db_conn.as_ref(),
                    cfg.alert_webhook.as_ref(),
                    &mut incidents,
                    GuardIncident {
                        timestamp: Utc::now(),
                        engine: "SBK".into(),
                        severity: format!("{:?}", det.level).to_uppercase(),
                        code: det.rule_id,
                        target: det.target,
                        detail: det.detail,
                    },
                );
            }
        }
    }

    Ok(GuardRunSummary {
        watch_dir: cfg.watch_dir.display().to_string(),
        mode: cfg.mode,
        self_hardened: harden.core_dumps_disabled,
        self_heals_performed,
        fs_events_processed,
        incidents,
    })
}

/// Size and modification time of each large file already judged, so repeated events for an
/// unchanged file do not hash it again.
type LargeSeen = HashMap<PathBuf, (u64, Option<SystemTime>)>;

/// Browsers and download tools write to these names and rename at the end; the finished file
/// gets its own event.
const PARTIAL_DOWNLOAD_SUFFIXES: [&str; 5] = [".crdownload", ".part", ".download", ".incomplete", ".partial"];

/// Read at most `cap` bytes of `path`; the flag says whether the file was longer.
fn read_capped(path: &Path, cap: usize) -> Option<(Vec<u8>, bool)> {
    use std::io::Read;
    let mut buf = Vec::new();
    fs::File::open(path).ok()?.take(cap as u64 + 1).read_to_end(&mut buf).ok()?;
    let truncated = buf.len() > cap;
    Some((buf, truncated))
}

/// Large-file scan for guard: skips partial downloads and files unchanged since the last scan.
fn large_file_detections(path: &Path, scanner: &SbkScanner, seen: &mut LargeSeen) -> Vec<usn_sbk::Detection> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    if PARTIAL_DOWNLOAD_SUFFIXES.iter().any(|s| name.ends_with(s)) {
        return Vec::new();
    }
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    let state = (meta.len(), meta.modified().ok());
    if seen.get(path) == Some(&state) {
        return Vec::new();
    }
    if seen.len() >= 4096 {
        seen.clear();
    }
    seen.insert(path.to_path_buf(), state);
    scanner.scan_large_file(path).0
}

#[allow(clippy::too_many_arguments)]
fn handle_fs_event(
    cfg: &GuardConfig,
    db: Option<&UsnDatabase>,
    dynamic_trap_names: &HashSet<String>,
    path: &Path,
    scanner: &SbkScanner,
    ransom_detector: &mut RansomwareDetector,
    incidents: &mut Vec<GuardIncident>,
    large_seen: &mut LargeSeen,
) {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    // Ignore internal trap manifest updates, quarantine vault contents and partial downloads
    if fname == ".usn_hwn_traps.json"
        || fname.ends_with(".usn.fec")
        || path.components().any(|c| c.as_os_str() == ".usn_quarantine")
        || cfg.quarantine_dir.as_ref().is_some_and(|q| path.starts_with(q))
        || [".crdownload", ".part", ".partial", ".download", ".tmp"].iter().any(|s| fname.ends_with(s))
    {
        return;
    }

    // Immediate HWN Canary check on touched decoy files (supports CSPRNG randomized stealth traps!)
    if dynamic_trap_names.contains(fname)
        || fname.contains("USN_CANARY")
        || fname == ".env.prod.backup"
        || fname == "id_ed25519_prod_recovery.key"
        || fname == "zzz_ARCHIVE_BACKUP_FINAL.sql"
    {
        record_incident(
            &cfg.incident_log,
            db,
            cfg.alert_webhook.as_ref(),
            incidents,
            GuardIncident {
                timestamp: Utc::now(),
                engine: "HWN".into(),
                severity: "CRITICAL".into(),
                code: "HWN_CANARY_LIVE_HIT".into(),
                target: path.display().to_string(),
                detail: "Real-time filesystem event on HWN canary/honey-token trap!".into(),
            },
        );
        return;
    }

    if !path.is_file() {
        return;
    }

    // Read the file once, at most SCAN_CAP + 1 bytes, and share the buffer between engines.
    // A larger file (a multi-GB checkpoint, say) is never loaded whole.
    const SCAN_CAP: usize = 16 * 1024 * 1024;
    let Some((bytes, truncated)) = read_capped(path, SCAN_CAP) else {
        return;
    };

    // Real-time HWN entropy & burst check (with Zero-Interference ML/Game exemption)
    if !truncated && bytes.len() <= 2 * 1024 * 1024 {
        let dec = ransom_detector.observe_write(0, path, &bytes);
        if dec.should_freeze {
            record_incident(
                &cfg.incident_log,
                db,
                cfg.alert_webhook.as_ref(),
                incidents,
                GuardIncident {
                    timestamp: Utc::now(),
                    engine: "HWN".into(),
                    severity: "CRITICAL".into(),
                    code: "HWN_RANSOMWARE_BURST".into(),
                    target: path.display().to_string(),
                    // File events do not say which process wrote the file, so nothing can be
                    // frozen here; only the Linux fanotify path knows the writer's PID.
                    detail: format!(
                        "{} (entropy={:.2}, mode={:?}; not frozen: file events do not identify the writing process)",
                        dec.reason,
                        shannon_entropy(&bytes),
                        cfg.mode
                    ),
                },
            );
        }
    }

    // Real-time SBK on-write scan (AV hashes + webshell + malicious Pickle AI models)
    // plus download / first-run checks (disguised executables, risky delivery types).
    // A file over the cap gets the large-file path: streamed hash and the pickle check for
    // model files (a multi-GB checkpoint written into a watched folder is still judged).
    let mut dets = if truncated {
        large_file_detections(path, scanner, large_seen)
    } else {
        scanner.scan_bytes(path, &bytes)
    };
    dets.extend(usn_sbk::download::assess_bytes(path, &bytes[..bytes.len().min(SCAN_CAP)], usn_sbk::download::read_origin(path)).detections);
    let must_isolate = dets.iter().any(|d| matches!(d.level, usn_sbk::ThreatLevel::Critical | usn_sbk::ThreatLevel::High));
    if must_isolate && cfg.mode == GuardMode::Enforce {
        let vault_dir = cfg.quarantine_dir.clone().unwrap_or_else(|| cfg.watch_dir.join(".usn_quarantine"));
        let reason = dets.iter().map(|d| d.rule_id.as_str()).collect::<Vec<_>>().join(",");
        let outcome = usn_sbk::QuarantineVault::open_with_local_key(&vault_dir, usn_crypto::CryptoTier::StandardAes)
            .and_then(|v| v.quarantine_file(path, &reason));
        let (code, detail) = match outcome {
            Ok(rec) => ("SBK_QUARANTINED", format!("moved to encrypted quarantine (rollback id {}): {reason}", rec.id)),
            Err(e) => ("SBK_QUARANTINE_FAILED", format!("could not quarantine: {e}")),
        };
        dets.push(usn_sbk::Detection {
            rule_id: code.into(),
            category: "containment".into(),
            level: usn_sbk::ThreatLevel::Critical,
            target: path.display().to_string(),
            detail,
            blake3: None,
        });
    }
    for det in dets {
        record_incident(
            &cfg.incident_log,
            db,
            cfg.alert_webhook.as_ref(),
            incidents,
            GuardIncident {
                timestamp: Utc::now(),
                engine: "SBK".into(),
                severity: format!("{:?}", det.level).to_uppercase(),
                code: det.rule_id,
                target: det.target,
                detail: det.detail,
            },
        );
    }
}

fn record_incident(
    log_path: &Option<PathBuf>,
    db: Option<&UsnDatabase>,
    alert_webhook: Option<&webhook::WebhookConfig>,
    incidents: &mut Vec<GuardIncident>,
    inc: GuardIncident,
) {
    // Deduplicate rapid repeated OS events for same (code, target) within same second
    if let Some(last) = incidents.last() {
        if last.code == inc.code
            && last.target == inc.target
            && (inc.timestamp - last.timestamp).num_milliseconds().abs() < 500
        {
            return;
        }
    }
    if let Some(lp) = log_path {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(lp) {
            if let Ok(line) = serde_json::to_string(&inc) {
                let _ = writeln!(f, "{line}");
            }
        }
    }
    if let Some(database) = db {
        let _ = database.insert_incident(
            &inc.engine,
            &inc.severity,
            &inc.code,
            &inc.target,
            &inc.detail,
        );
    }
    if let Some(wh) = alert_webhook {
        if wh.should_dispatch(&inc.severity) {
            let wh_clone = wh.clone();
            let inc_clone = inc.clone();
            std::thread::spawn(move || {
                let _ = webhook::send_webhook_alert(&wh_clone, &inc_clone);
            });
        }
    }
    incidents.push(inc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use usn_crypto::HybridSigningKeypair;
    use usn_selfprotect::{seal_golden_anchor, unlock_anchor_dir};

    #[test]
    fn live_guard_detects_ransomware_canary_webshell_and_self_heals_defender() {
        let base = std::env::temp_dir().join(format!("usn_guard_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let watch_dir = base.join("srv_www");
        let anchor_dir = base.join("anchor");
        let defender_sim = base.join("usn_live_copy");
        let log_file = base.join("incidents.ndjson");
        let db_file = base.join("guard.db");
        fs::create_dir_all(&watch_dir).unwrap();
        // Keep the tripwire registry of deployed decoys out of the real profile.
        std::env::set_var("USN_HOME", base.join("usn_home"));

        let original_defender = b"USULNYUK-DEFENDER-IMAGE-TRUSTED".repeat(128);
        fs::write(&defender_sim, &original_defender).unwrap();
        let signer = HybridSigningKeypair::generate().unwrap();
        seal_golden_anchor(&defender_sim, &anchor_dir, &signer).unwrap();

        // Attacker tampers with defender binary BEFORE guard starts -> guard must self-heal first!
        fs::write(&defender_sim, b"TROJANIZED").unwrap();

        let cfg = GuardConfig {
            watch_dir: watch_dir.clone(),
            mode: GuardMode::Freeze,
            deploy_hwn_traps: true,
            self_anchor_dir: Some(anchor_dir.clone()),
            self_target_file: Some(defender_sim.clone()),
            incident_log: Some(log_file.clone()),
            db_path: Some(db_file.clone()),
            alert_webhook: None,
            deny_debugger_attach: false,
            quarantine_dir: None,
            // Long enough for a slow macOS runner: self-heal, trap deployment and FSEvents
            // delivery all have to fit inside the run (2.4 s failed twice on macOS CI).
            duration: Some(Duration::from_millis(6000)),
        };

        let watch_clone = watch_dir.clone();
        let log_clone = log_file.clone();
        let attacker = std::thread::spawn(move || {
            // The trap manifest is written before the watcher starts, and macOS FSEvents
            // starts asynchronously, so a file dropped right after the manifest appears can
            // be missed. Rewrite the webshell until guard logs it: that proves the watcher is live.
            let webshell =
                usn_sbk::fixtures::php_webshell(usn_sbk::fixtures::PhpSample::EvalB64PostP);
            for _ in 0..40 {
                // 1. Drop PHP webshell
                let _ = fs::write(watch_clone.join("evil.php"), &webshell);
                std::thread::sleep(Duration::from_millis(100));
                let logged = fs::read_to_string(&log_clone)
                    .map(|s| s.contains("SBK-WEBSHELL-PHP"))
                    .unwrap_or(false);
                if logged {
                    break;
                }
            }
            // 2. Encrypt head canary
            let high_ent: Vec<u8> = (0..4096).map(|i| ((i * 197 + 17) % 256) as u8).collect();
            let _ = fs::write(
                watch_clone.join("000_DO_NOT_TOUCH_USN_CANARY.txt"),
                &high_ent,
            );
        });

        let summary = run_guard(cfg).unwrap();
        attacker.join().unwrap();

        // 1. Defender healed ITSELF first!
        assert_eq!(summary.self_heals_performed, 1);
        assert_eq!(fs::read(&defender_sim).unwrap(), original_defender);
        assert!(summary.incidents.iter().any(|i| i.code == "SELF_TAMPER_HEALED"));

        // 2. Caught both live canary hit/trip and live webshell drop AND persisted to SQLite DB!
        assert!(summary
            .incidents
            .iter()
            .any(|i| i.code == "HWN_CANARY_LIVE_HIT" || i.code == "HWN_CANARY_TRIPPED"));
        assert!(summary.incidents.iter().any(|i| i.code == "SBK-WEBSHELL-PHP"));
        assert!(log_file.exists());
        let db = UsnDatabase::open(&db_file).unwrap();
        assert!(db.list_recent_incidents(20).unwrap().len() >= 3);

        unlock_anchor_dir(&anchor_dir).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn enforce_mode_quarantines_disguised_download_and_keeps_normal_files() {
        let base = std::env::temp_dir().join(format!("usn_guard_dl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let downloads = base.join("Downloads");
        let vault = base.join("vault");
        fs::create_dir_all(&downloads).unwrap();
        let cfg = GuardConfig {
            watch_dir: downloads.clone(),
            mode: GuardMode::Enforce,
            deploy_hwn_traps: false,
            self_anchor_dir: None,
            self_target_file: None,
            incident_log: None,
            db_path: None,
            alert_webhook: None,
            deny_debugger_attach: false,
            quarantine_dir: Some(vault.clone()),
            duration: None,
        };
        let scanner = SbkScanner::new();
        let mut rd = RansomwareDetector::new(Duration::from_secs(2), 4, 7.35);
        let mut incidents = Vec::new();
        let traps = HashSet::new();

        // Harmless bytes shaped like a Windows program, named like a PDF invoice.
        let lure = downloads.join("invoice.pdf.exe");
        fs::write(&lure, b"MZ\x90\x00harmless-test-bytes").unwrap();
        handle_fs_event(&cfg, None, &traps, &lure, &scanner, &mut rd, &mut incidents, &mut LargeSeen::new());
        assert!(!lure.exists(), "disguised executable must be removed from Downloads");
        assert!(incidents.iter().any(|i| i.code == "SBK-DL-DOUBLE-EXTENSION"));
        assert!(incidents.iter().any(|i| i.code == "SBK_QUARANTINED"));

        let normal = downloads.join("notes.txt");
        fs::write(&normal, b"meeting notes").unwrap();
        let before = incidents.len();
        handle_fs_event(&cfg, None, &traps, &normal, &scanner, &mut rd, &mut incidents, &mut LargeSeen::new());
        assert!(normal.exists());
        assert_eq!(incidents.len(), before);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn large_model_written_into_watched_dir_is_judged_once() {
        let base = std::env::temp_dir().join(format!("usn_guard_large_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cfg = GuardConfig {
            watch_dir: base.clone(),
            mode: GuardMode::Monitor,
            deploy_hwn_traps: false,
            self_anchor_dir: None,
            self_target_file: None,
            incident_log: None,
            db_path: None,
            alert_webhook: None,
            deny_debugger_attach: false,
            quarantine_dir: None,
            duration: None,
        };
        let scanner = SbkScanner::new();
        let mut rd = RansomwareDetector::new(Duration::from_secs(2), 4, 7.35);
        let (mut incidents, traps, mut seen) = (Vec::new(), HashSet::new(), LargeSeen::new());
        let pad = vec![0u8; 17 * 1024 * 1024];
        let zip = usn_sbk::fixtures::stored_zip(&[("archive/data/0", &pad), ("archive/data.pkl", usn_sbk::fixtures::EVIL_PICKLE)]);
        let rce = |inc: &[GuardIncident]| inc.iter().filter(|i| i.code == "SBK-AI-MODEL-RCE-ZIP").count();

        // Still downloading: not judged.
        let partial = base.join("model.pt.crdownload");
        fs::write(&partial, &zip).unwrap();
        handle_fs_event(&cfg, None, &traps, &partial, &scanner, &mut rd, &mut incidents, &mut seen);
        assert_eq!(rce(&incidents), 0);

        // Finished file: judged once; a second event for the unchanged file is skipped.
        let done = base.join("model.pt");
        fs::rename(&partial, &done).unwrap();
        handle_fs_event(&cfg, None, &traps, &done, &scanner, &mut rd, &mut incidents, &mut seen);
        assert_eq!(rce(&incidents), 1, "{incidents:?}");
        handle_fs_event(&cfg, None, &traps, &done, &scanner, &mut rd, &mut incidents, &mut seen);
        assert_eq!(rce(&incidents), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ransomware_burst_without_writer_pid_says_it_was_not_frozen() {
        let base = std::env::temp_dir().join(format!("usn_guard_burst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cfg = GuardConfig {
            watch_dir: base.clone(),
            mode: GuardMode::Freeze,
            deploy_hwn_traps: false,
            self_anchor_dir: None,
            self_target_file: None,
            incident_log: None,
            db_path: None,
            alert_webhook: None,
            deny_debugger_attach: false,
            quarantine_dir: None,
            duration: None,
        };
        let scanner = SbkScanner::new();
        let mut rd = RansomwareDetector::new(Duration::from_secs(2), 4, 7.35);
        let mut incidents = Vec::new();
        let traps = HashSet::new();
        let high_ent: Vec<u8> = (0..65536).map(|i| ((i * 197 + 17) % 256) as u8).collect();
        for i in 0..4 {
            let f = base.join(format!("doc{i}.locked"));
            fs::write(&f, &high_ent).unwrap();
            handle_fs_event(&cfg, None, &traps, &f, &scanner, &mut rd, &mut incidents, &mut LargeSeen::new());
        }
        let burst = incidents.iter().find(|i| i.code == "HWN_RANSOMWARE_BURST").expect("burst detected");
        assert!(burst.detail.contains("not frozen"), "{}", burst.detail);
        let _ = fs::remove_dir_all(&base);
    }
}
