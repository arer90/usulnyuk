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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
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
    /// Default: `$USN_HOME/quarantine` (outside the watched tree), else `<watch_dir>/.usn_quarantine`.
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
    /// The most recent incidents (at most 1000); `incidents_total` counts all of this run.
    pub incidents: Vec<GuardIncident>,
    #[serde(default)]
    pub incidents_total: usize,
}

/// Most recent incidents kept in memory; older ones stay in the NDJSON log and the DB.
const MAX_KEPT_INCIDENTS: usize = 1000;
/// Filesystem events queued between the watcher thread and the guard loop. When the queue is
/// full, events are dropped and the guard rescans instead of growing without bound.
const EVENT_QUEUE_CAP: usize = 4096;
/// Repeat events for one path within this window are coalesced into one scan.
const DEBOUNCE: Duration = Duration::from_millis(500);
/// A path written without pause is still rescanned at least this often.
const DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(2);
/// On (re)start and rescan, files modified within this window are scanned once, so a file
/// written while no watch was active is still judged.
const RESYNC_RECENT: Duration = Duration::from_secs(3600);
/// Upper bound on directory entries visited by one resync walk.
const RESYNC_MAX_ENTRIES: usize = 50_000;

/// Recorded incidents: the most recent [`MAX_KEPT_INCIDENTS`] plus a running total.
#[derive(Debug, Default)]
struct Incidents {
    recent: Vec<GuardIncident>,
    total: usize,
}

impl Incidents {
    fn push(&mut self, inc: GuardIncident) {
        self.total += 1;
        self.recent.push(inc);
        if self.recent.len() > MAX_KEPT_INCIDENTS {
            let excess = self.recent.len() - MAX_KEPT_INCIDENTS;
            self.recent.drain(..excess);
        }
    }
}

impl std::ops::Deref for Incidents {
    type Target = Vec<GuardIncident>;
    fn deref(&self) -> &Vec<GuardIncident> {
        &self.recent
    }
}

/// Start the real-time Usulnyuk Guardian daemon.
pub fn run_guard(cfg: GuardConfig) -> anyhow::Result<GuardRunSummary> {
    run_guard_until(cfg, &AtomicBool::new(false))
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn request_stop(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Make SIGTERM and SIGINT ask the guard to stop instead of killing it, so a service manager
/// stop still gets the final trap sweep and the summary. Pass the flag to [`run_guard_until`].
pub fn stop_on_termination_signals() -> &'static AtomicBool {
    #[cfg(unix)]
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGINT, request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
    &STOP_REQUESTED
}

/// [`run_guard`] that also ends, after the final trap sweep, once `stop` is set.
pub fn run_guard_until(cfg: GuardConfig, stop: &AtomicBool) -> anyhow::Result<GuardRunSummary> {
    // STEP 0 (MOST CRITICAL): Protect Ourselves First & Apply Real OS CPU/Disk I/O Throttling!
    let harden = harden_process_memory(cfg.deny_debugger_attach)?;
    let _prio = apply_low_interference_priority(10);
    let mut self_heals_performed = 0usize;
    let mut incidents = Incidents::default();
    let db_conn = cfg.db_path.as_deref().and_then(|p| {
        // Created owner-only before SQLite opens it; its WAL/SHM files inherit the mode.
        let _ = open_private_append(p);
        UsnDatabase::open(p).ok()
    });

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
    let mut trap_hash_by_path: HashMap<PathBuf, (String, DateTime<Utc>)> = HashMap::new();
    if cfg.deploy_hwn_traps {
        // Reuse the traps of an earlier run; deploy only when none are there.
        let manifest = usn_hwn::ensure_traps_registered(&cfg.watch_dir)?;
        dynamic_trap_names = trap_names(&manifest);
        trap_hash_by_path = trap_hashes(&manifest);
    }

    // Set up OS-native real-time filesystem watcher (bounded queue; overflow triggers a rescan)
    let (tx, rx) = mpsc::sync_channel::<notify::Result<Event>>(EVENT_QUEUE_CAP);
    let overflowed = Arc::new(AtomicBool::new(false));
    let overflow_flag = Arc::clone(&overflowed);
    let mut watcher = RecommendedWatcher::new(
        move |res| {
            if let Err(mpsc::TrySendError::Full(_)) = tx.try_send(res) {
                overflow_flag.store(true, Ordering::Relaxed);
            }
        },
        Config::default(),
    )?;
    watcher.watch(&cfg.watch_dir, RecursiveMode::Recursive)?;

    let scanner = SbkScanner::new();
    let mut ransom_detector = RansomwareDetector::new(Duration::from_secs(2), 4, 7.35);
    let mut governor = WorkloadGovernor::new();

    let started = Instant::now();
    let mut last_periodic = Instant::now();
    let mut sweep_interval = Duration::from_secs(5);
    let mut fs_events_processed = 0usize;
    let mut large_seen = LargeSeen::new();
    let mut debounce = Debounce::default();
    let mut alerted_traps: HashSet<String> = HashSet::new();
    let mut alerted_procs: HashSet<String> = HashSet::new();
    let mut watch_errors: HashSet<String> = HashSet::new();
    let mut root_missing = false;

    // The watcher is live: judge what is already there, so a file written before it started
    // (or while the guard was down) is not missed, and check the traps right away.
    let mut needs_resync = true;

    loop {
        if stop.load(Ordering::SeqCst) || cfg.duration.is_some_and(|limit| started.elapsed() >= limit) {
            // Final trap verification sweep before graceful exit so coalesced OS events never slip past
            if cfg.deploy_hwn_traps {
                record_trap_sweep(&cfg, db_conn.as_ref(), &mut alerted_traps, &mut incidents);
            }
            break;
        }

        if needs_resync && !root_missing {
            needs_resync = false;
            resync(&cfg, db_conn.as_ref(), &dynamic_trap_names, &scanner, &mut incidents, &mut large_seen, &mut alerted_traps);
        }

        // Event-driven wait (zero busy-spin): wakes immediately on OS kqueue/inotify event
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(event)) => {
                fs_events_processed += 1;
                if event.need_rescan() {
                    needs_resync = true;
                }
                let now = Instant::now();
                for path in event.paths {
                    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or_default();
                    // Canary hits are never delayed; other paths are debounced. A trap deployed
                    // moments ago whose content is still as deployed is the guard's own write
                    // (FSEvents delivers those after the watch starts), not a hit.
                    let canary = is_canary_name(fname, &dynamic_trap_names);
                    if canary && is_own_fresh_trap_write(&trap_hash_by_path, &path, Utc::now()) {
                        continue;
                    }
                    if canary || debounce.admit(&path, now) {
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
            }
            Ok(Err(e)) => {
                if let Some(inc) = watch_error_incident(&e, &cfg.watch_dir, &mut watch_errors) {
                    record_incident(&cfg.incident_log, db_conn.as_ref(), cfg.alert_webhook.as_ref(), &mut incidents, inc);
                    // Events may have been lost with the error.
                    needs_resync = true;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        for path in debounce.due(Instant::now()) {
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
        if overflowed.swap(false, Ordering::Relaxed) {
            needs_resync = true;
        }

        // The watched root can vanish (deleted, unmounted). Report it once and retry the watch
        // until the directory is back, then restore the traps and rescan.
        if !cfg.watch_dir.is_dir() {
            if !root_missing {
                root_missing = true;
                record_incident(
                    &cfg.incident_log,
                    db_conn.as_ref(),
                    cfg.alert_webhook.as_ref(),
                    &mut incidents,
                    GuardIncident {
                        timestamp: Utc::now(),
                        engine: "GUARD".into(),
                        severity: "HIGH".into(),
                        code: "GUARD_WATCH_ROOT_MISSING".into(),
                        target: cfg.watch_dir.display().to_string(),
                        detail: "watched directory disappeared; watching resumes when it is back".into(),
                    },
                );
            }
        } else if root_missing {
            if cfg.deploy_hwn_traps {
                if let Ok(m) = usn_hwn::ensure_traps_registered(&cfg.watch_dir) {
                    dynamic_trap_names = trap_names(&m);
                    trap_hash_by_path = trap_hashes(&m);
                }
            }
            let _ = watcher.unwatch(&cfg.watch_dir);
            if watcher.watch(&cfg.watch_dir, RecursiveMode::Recursive).is_ok() {
                root_missing = false;
                needs_resync = true;
            }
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

            // 2. Verify HWN canaries (each tripped trap is reported once, not every sweep)
            if cfg.deploy_hwn_traps {
                record_trap_sweep(&cfg, db_conn.as_ref(), &mut alerted_traps, &mut incidents);
            }

            // 3. SBK process behavioral invariants (webshell -> shell, /tmp exec), once per process
            record_process_findings(&cfg, db_conn.as_ref(), audit_running_processes(), &mut alerted_procs, &mut incidents);
        }
    }

    Ok(GuardRunSummary {
        watch_dir: cfg.watch_dir.display().to_string(),
        mode: cfg.mode,
        self_hardened: harden.core_dumps_disabled,
        self_heals_performed,
        fs_events_processed,
        incidents_total: incidents.total,
        incidents: incidents.recent,
    })
}

fn trap_names(manifest: &usn_hwn::TrapManifest) -> HashSet<String> {
    manifest
        .traps
        .iter()
        .filter_map(|t| Path::new(&t.path).file_name().and_then(|s| s.to_str()).map(str::to_string))
        .collect()
}

fn trap_hashes(manifest: &usn_hwn::TrapManifest) -> HashMap<PathBuf, (String, DateTime<Utc>)> {
    manifest
        .traps
        .iter()
        .map(|t| (PathBuf::from(&t.path), (t.expected_blake3.clone(), t.deployed_at)))
        .collect()
}

/// How long after deployment an event on an unchanged trap is taken as the guard's own write.
const OWN_TRAP_WRITE_WINDOW_SECS: i64 = 10;

/// True when `path` is a trap deployed within [`OWN_TRAP_WRITE_WINDOW_SECS`] of `now` whose
/// content still matches its manifest hash. Later events on a trap (chmod, touch, read with
/// atime) are hits even when the content is unchanged.
fn is_own_fresh_trap_write(
    trap_hash_by_path: &HashMap<PathBuf, (String, DateTime<Utc>)>,
    path: &Path,
    now: DateTime<Utc>,
) -> bool {
    trap_hash_by_path.get(path).is_some_and(|(expected, deployed_at)| {
        (now - *deployed_at).num_seconds() <= OWN_TRAP_WRITE_WINDOW_SECS
            && fs::read(path).is_ok_and(|b| usn_crypto::blake3_hex(&b) == *expected)
    })
}

/// Decoy names: deployed traps plus the fixed canary names.
fn is_canary_name(fname: &str, dynamic_trap_names: &HashSet<String>) -> bool {
    dynamic_trap_names.contains(fname)
        || fname.contains("USN_CANARY")
        || fname == ".env.prod.backup"
        || fname == "id_ed25519_prod_recovery.key"
        || fname == "zzz_ARCHIVE_BACKUP_FINAL.sql"
}

/// Enforce-mode vault: `quarantine_dir`, else `$USN_HOME/quarantine`, outside the watched tree
/// (which may be web-served); `<watch_dir>/.usn_quarantine` only when no home is known.
fn quarantine_dir(cfg: &GuardConfig) -> PathBuf {
    cfg.quarantine_dir
        .clone()
        .or_else(|| usn_sbk::tripwire::usn_home().map(|h| h.join("quarantine")))
        .unwrap_or_else(|| cfg.watch_dir.join(".usn_quarantine"))
}

/// Open `path` for appending, creating it owner-only (0600 on Unix) if it does not exist.
fn open_private_append(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Leading- and trailing-edge debounce per path. The first event for a path is handled at once;
/// repeats within [`DEBOUNCE`] are parked and handled once the path has been quiet for
/// [`DEBOUNCE`], or has waited [`DEBOUNCE_MAX_WAIT`], so the last write is never dropped.
#[derive(Default)]
struct Debounce {
    last_handled: HashMap<PathBuf, Instant>,
    /// Parked path -> (first parked, last event).
    parked: HashMap<PathBuf, (Instant, Instant)>,
}

impl Debounce {
    /// True when the event should be handled now; false when it was parked.
    fn admit(&mut self, path: &Path, now: Instant) -> bool {
        let recent = self.last_handled.get(path).is_some_and(|t| now.duration_since(*t) < DEBOUNCE);
        if recent || self.parked.contains_key(path) {
            self.parked.entry(path.to_path_buf()).or_insert((now, now)).1 = now;
            return false;
        }
        self.last_handled.insert(path.to_path_buf(), now);
        true
    }

    /// Parked paths whose scan is due now.
    fn due(&mut self, now: Instant) -> Vec<PathBuf> {
        let due: Vec<PathBuf> = self
            .parked
            .iter()
            .filter(|(_, (first, last))| now.duration_since(*last) >= DEBOUNCE || now.duration_since(*first) >= DEBOUNCE_MAX_WAIT)
            .map(|(p, _)| p.clone())
            .collect();
        for p in &due {
            self.parked.remove(p);
            self.last_handled.insert(p.clone(), now);
        }
        self.last_handled.retain(|_, t| now.duration_since(*t) < DEBOUNCE);
        due
    }
}

/// Incidents whose key was not alerting in the previous sweep. `alerted` becomes the set of
/// keys alerting now, so a condition that clears and comes back is reported again.
fn state_changes(current: Vec<(String, GuardIncident)>, alerted: &mut HashSet<String>) -> Vec<GuardIncident> {
    let mut now_alerting = HashSet::new();
    let mut fresh = Vec::new();
    for (key, inc) in current {
        if now_alerting.insert(key.clone()) && !alerted.contains(&key) {
            fresh.push(inc);
        }
    }
    *alerted = now_alerting;
    fresh
}

/// Verify the traps and record each newly tripped one (keyed by path).
fn record_trap_sweep(cfg: &GuardConfig, db: Option<&UsnDatabase>, alerted: &mut HashSet<String>, incidents: &mut Incidents) {
    let Ok(alerts) = verify_traps(&cfg.watch_dir) else {
        return;
    };
    let current = alerts
        .into_iter()
        .map(|a| {
            let inc = GuardIncident {
                timestamp: a.detected_at,
                engine: "HWN".into(),
                severity: "CRITICAL".into(),
                code: "HWN_CANARY_TRIPPED".into(),
                target: a.path.clone(),
                detail: format!("{} ({})", a.status, a.watermark),
            };
            (a.path, inc)
        })
        .collect();
    for inc in state_changes(current, alerted) {
        record_incident(&cfg.incident_log, db, cfg.alert_webhook.as_ref(), incidents, inc);
    }
}

/// Record process-audit findings once per (rule, pid); a pid that clears and reappears is new.
fn record_process_findings(
    cfg: &GuardConfig,
    db: Option<&UsnDatabase>,
    dets: Vec<usn_sbk::Detection>,
    alerted: &mut HashSet<String>,
    incidents: &mut Incidents,
) {
    let current = dets
        .into_iter()
        .map(|det| {
            // Process targets start with `pid=<n>`.
            let pid = det.target.split_whitespace().next().unwrap_or_default().to_string();
            let key = format!("{}|{pid}", det.rule_id);
            let inc = GuardIncident {
                timestamp: Utc::now(),
                engine: "SBK".into(),
                severity: format!("{:?}", det.level).to_uppercase(),
                code: det.rule_id,
                target: det.target,
                detail: det.detail,
            };
            (key, inc)
        })
        .collect();
    for inc in state_changes(current, alerted) {
        record_incident(&cfg.incident_log, db, cfg.alert_webhook.as_ref(), incidents, inc);
    }
}

/// A watch error as an incident, once per distinct message.
fn watch_error_incident(err: &notify::Error, watch_dir: &Path, seen: &mut HashSet<String>) -> Option<GuardIncident> {
    let msg = err.to_string();
    if seen.len() >= 256 {
        seen.clear();
    }
    if !seen.insert(msg.clone()) {
        return None;
    }
    let target = err.paths.first().unwrap_or(&watch_dir.to_path_buf()).display().to_string();
    Some(GuardIncident {
        timestamp: Utc::now(),
        engine: "GUARD".into(),
        severity: "HIGH".into(),
        code: "GUARD_WATCH_ERROR".into(),
        target,
        detail: format!("filesystem watch error, events may have been missed (rescanning): {msg}"),
    })
}

/// Regular files under `root` modified at or after `since`, without following symlinks or
/// entering the quarantine vault, visiting at most [`RESYNC_MAX_ENTRIES`] entries.
fn recent_files(root: &Path, quarantine: &Path, since: SystemTime) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            visited += 1;
            if visited > RESYNC_MAX_ENTRIES {
                return out;
            }
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                if entry.file_name() != ".usn_quarantine" && path != quarantine {
                    stack.push(path);
                }
            } else if ft.is_file() && entry.metadata().ok().and_then(|m| m.modified().ok()).is_some_and(|t| t >= since) {
                out.push(path);
            }
        }
    }
    out
}

/// Scan recently modified files once and verify the traps: run at start, after a rescan
/// notice or queue overflow, and when the watched root comes back.
fn resync(
    cfg: &GuardConfig,
    db: Option<&UsnDatabase>,
    dynamic_trap_names: &HashSet<String>,
    scanner: &SbkScanner,
    incidents: &mut Incidents,
    large_seen: &mut LargeSeen,
    alerted_traps: &mut HashSet<String>,
) {
    let since = SystemTime::now().checked_sub(RESYNC_RECENT).unwrap_or(SystemTime::UNIX_EPOCH);
    // Existing files are not a burst of fresh writes: keep them away from the burst detector.
    let mut no_burst = RansomwareDetector::new(Duration::from_secs(2), usize::MAX, 7.35);
    for path in recent_files(&cfg.watch_dir, &quarantine_dir(cfg), since) {
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        // Traps are checked against their manifest below, not reported as live hits.
        if is_canary_name(fname, dynamic_trap_names) {
            continue;
        }
        handle_fs_event(cfg, db, dynamic_trap_names, &path, scanner, &mut no_burst, incidents, large_seen);
    }
    if cfg.deploy_hwn_traps {
        record_trap_sweep(cfg, db, alerted_traps, incidents);
    }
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
    incidents: &mut Incidents,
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
        || path.starts_with(quarantine_dir(cfg))
        || [".crdownload", ".part", ".partial", ".download", ".tmp"].iter().any(|s| fname.ends_with(s))
    {
        return;
    }

    // Immediate HWN Canary check on touched decoy files (supports CSPRNG randomized stealth traps!)
    if is_canary_name(fname, dynamic_trap_names) {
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
        let vault_dir = quarantine_dir(cfg);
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
    incidents: &mut Incidents,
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
        if let Ok(mut f) = open_private_append(lp) {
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
        let mut incidents = Incidents::default();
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
        let (mut incidents, traps, mut seen) = (Incidents::default(), HashSet::new(), LargeSeen::new());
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
        let mut incidents = Incidents::default();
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

    fn quiet_cfg(watch_dir: &Path) -> GuardConfig {
        GuardConfig {
            watch_dir: watch_dir.to_path_buf(),
            mode: GuardMode::Monitor,
            deploy_hwn_traps: false,
            self_anchor_dir: None,
            self_target_file: None,
            incident_log: None,
            db_path: None,
            alert_webhook: None,
            deny_debugger_attach: false,
            quarantine_dir: None,
            duration: Some(Duration::ZERO),
        }
    }

    fn test_base(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("usn_guard_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn startup_sweep_sees_files_dropped_before_the_watcher_started() {
        let base = test_base("startup");
        let www = base.join("www");
        fs::create_dir_all(www.join("uploads")).unwrap();
        fs::write(
            www.join("uploads/evil.php"),
            usn_sbk::fixtures::php_webshell(usn_sbk::fixtures::PhpSample::EvalB64PostP),
        )
        .unwrap();
        let mut cfg = quiet_cfg(&www);
        cfg.duration = Some(Duration::from_millis(300));
        let summary = run_guard(cfg).unwrap();
        assert!(summary.incidents.iter().any(|i| i.code == "SBK-WEBSHELL-PHP"), "{:?}", summary.incidents);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn guard_rewatches_a_deleted_and_recreated_root() {
        let base = test_base("rewatch");
        let www = base.join("www");
        fs::create_dir_all(&www).unwrap();
        let mut cfg = quiet_cfg(&www);
        // Room for slow macOS CI runners to deliver the events after the re-watch.
        cfg.duration = Some(Duration::from_millis(10000));
        let w = www.clone();
        let attacker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            fs::remove_dir_all(&w).unwrap();
            // Keep the root gone longer than one guard loop pass can block on a slow runner
            // (a rescan), so the loop's existence check sees it missing.
            std::thread::sleep(Duration::from_millis(2500));
            fs::create_dir_all(&w).unwrap();
            std::thread::sleep(Duration::from_millis(700));
            fs::write(
                w.join("evil.php"),
                usn_sbk::fixtures::php_webshell(usn_sbk::fixtures::PhpSample::EvalB64PostP),
            )
            .unwrap();
        });
        let summary = run_guard(cfg).unwrap();
        attacker.join().unwrap();
        let codes: Vec<&str> = summary.incidents.iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&"GUARD_WATCH_ROOT_MISSING"), "{codes:?}");
        assert!(codes.contains(&"SBK-WEBSHELL-PHP"), "{codes:?}");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn incident_log_and_db_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = test_base("perms");
        let www = base.join("www");
        fs::create_dir_all(&www).unwrap();
        let mut cfg = quiet_cfg(&www);
        cfg.db_path = Some(base.join("guard.db"));
        cfg.incident_log = Some(base.join("incidents.ndjson"));
        fs::write(
            www.join("evil.php"),
            usn_sbk::fixtures::php_webshell(usn_sbk::fixtures::PhpSample::EvalB64PostP),
        )
        .unwrap();
        cfg.duration = Some(Duration::from_millis(300));
        run_guard(cfg).unwrap();
        for f in ["guard.db", "incidents.ndjson"] {
            let mode = fs::metadata(base.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f}");
        }
        let _ = fs::remove_dir_all(&base);
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn tripped_trap_is_reported_once_until_it_clears() {
        let base = test_base("trapdedup");
        let www = base.join("www");
        let manifest = usn_hwn::ensure_traps(&www).unwrap();
        let mut cfg = quiet_cfg(&www);
        cfg.deploy_hwn_traps = true;
        let (mut inc, mut alerted) = (Incidents::default(), HashSet::new());
        let trips = |inc: &Incidents| inc.iter().filter(|i| i.code == "HWN_CANARY_TRIPPED").count();

        record_trap_sweep(&cfg, None, &mut alerted, &mut inc);
        assert_eq!(trips(&inc), 0);
        let original = fs::read(&manifest.traps[0].path).unwrap();
        fs::write(&manifest.traps[0].path, b"encrypted").unwrap();
        for _ in 0..5 {
            record_trap_sweep(&cfg, None, &mut alerted, &mut inc);
        }
        assert_eq!(trips(&inc), 1, "a tripped trap must not be re-recorded every sweep");
        // Restored, then tripped again: a new state change.
        fs::write(&manifest.traps[0].path, original).unwrap();
        record_trap_sweep(&cfg, None, &mut alerted, &mut inc);
        // Past record_incident's 500 ms same-target burst filter.
        std::thread::sleep(ms(600));
        fs::remove_file(&manifest.traps[0].path).unwrap();
        record_trap_sweep(&cfg, None, &mut alerted, &mut inc);
        assert_eq!(trips(&inc), 2);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn in_memory_incidents_are_bounded_but_counted() {
        let mut inc = Incidents::default();
        for i in 0..1500 {
            record_incident(
                &None,
                None,
                None,
                &mut inc,
                GuardIncident {
                    timestamp: Utc::now(),
                    engine: "HWN".into(),
                    severity: "CRITICAL".into(),
                    code: "X".into(),
                    target: format!("t{i}"),
                    detail: String::new(),
                },
            );
        }
        assert_eq!(inc.len(), MAX_KEPT_INCIDENTS);
        assert_eq!(inc.total, 1500);
        assert_eq!(inc.last().unwrap().target, "t1499");
    }

    #[test]
    fn process_finding_is_reported_once_per_process() {
        let base = test_base("procdedup");
        let cfg = quiet_cfg(&base);
        let det = |pid: u32| usn_sbk::Detection {
            rule_id: "SBK-INV-TMPEXEC".into(),
            category: "hacking:suspicious-exec".into(),
            level: usn_sbk::ThreatLevel::High,
            target: format!("pid={pid} (/tmp/miner)"),
            detail: "tmp exec".into(),
            blake3: None,
        };
        let (mut inc, mut alerted) = (Incidents::default(), HashSet::new());
        for _ in 0..3 {
            record_process_findings(&cfg, None, vec![det(42)], &mut alerted, &mut inc);
        }
        assert_eq!(inc.len(), 1);
        record_process_findings(&cfg, None, vec![det(42), det(43)], &mut alerted, &mut inc);
        assert_eq!(inc.len(), 2);
        // pid 42 exits, then the pid is reused by a new offender.
        record_process_findings(&cfg, None, vec![], &mut alerted, &mut inc);
        record_process_findings(&cfg, None, vec![det(42)], &mut alerted, &mut inc);
        assert_eq!(inc.len(), 3);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn repeated_writes_to_one_path_are_coalesced_without_losing_the_last() {
        let mut d = Debounce::default();
        let t0 = Instant::now();
        let log = Path::new("/srv/www/app.log");
        assert!(d.admit(log, t0), "first event is handled at once");
        for i in 1..50 {
            assert!(!d.admit(log, t0 + ms(i * 10)));
        }
        assert!(d.admit(Path::new("/srv/www/other.php"), t0 + ms(100)), "other paths are independent");
        assert!(d.due(t0 + ms(600)).is_empty(), "last write 110 ms ago: still settling");
        assert_eq!(d.due(t0 + ms(1000)), vec![log.to_path_buf()], "trailing scan after 500 ms quiet");
        assert!(d.due(t0 + ms(1500)).is_empty());

        // Written non-stop: rescanned every DEBOUNCE_MAX_WAIT, not on every event.
        let t1 = t0 + ms(3000);
        assert!(d.admit(log, t1));
        let mut handled = 0;
        for i in 1..=400u64 {
            let now = t1 + ms(i * 10);
            if d.admit(log, now) {
                handled += 1;
            }
            handled += d.due(now).len();
        }
        assert!((1..=2).contains(&handled), "{handled} scans for 400 events in 4 s");
    }

    #[test]
    fn watch_errors_become_one_incident_each() {
        let mut seen = HashSet::new();
        let root = Path::new("/srv/www");
        let err = || notify::Error::generic("inotify watch limit reached");
        let inc = watch_error_incident(&err(), root, &mut seen).expect("first error recorded");
        assert_eq!(inc.code, "GUARD_WATCH_ERROR");
        assert!(watch_error_incident(&err(), root, &mut seen).is_none());
        assert!(watch_error_incident(&notify::Error::generic("other"), root, &mut seen).is_some());
    }

    #[test]
    fn default_quarantine_is_outside_the_watched_tree() {
        let cfg = quiet_cfg(Path::new("/var/www"));
        if usn_sbk::tripwire::usn_home().is_some() {
            assert!(!quarantine_dir(&cfg).starts_with("/var/www"), "{:?}", quarantine_dir(&cfg));
        }
    }

    #[test]
    fn own_trap_writes_are_not_live_hits_but_changes_are() {
        let base = test_base("ownwrite");
        let manifest = usn_hwn::deploy_traps(&base).unwrap();
        let hashes = trap_hashes(&manifest);
        let trap = PathBuf::from(&manifest.traps[0].path);
        let now = Utc::now();
        assert!(is_own_fresh_trap_write(&hashes, &trap, now), "event from deploying the trap itself");
        let later = now + chrono::Duration::seconds(OWN_TRAP_WRITE_WINDOW_SECS + 1);
        assert!(!is_own_fresh_trap_write(&hashes, &trap, later), "unchanged trap touched later");
        fs::write(&trap, b"encrypted").unwrap();
        assert!(!is_own_fresh_trap_write(&hashes, &trap, now));
        fs::remove_file(&trap).unwrap();
        assert!(!is_own_fresh_trap_write(&hashes, &trap, now));
        assert!(!is_own_fresh_trap_write(&hashes, &base.join("USN_CANARY_unlisted.txt"), now));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn sigterm_stops_an_unbounded_guard_with_a_summary() {
        let base = test_base("sigterm");
        let mut cfg = quiet_cfg(&base);
        cfg.duration = None;
        let stop = stop_on_termination_signals();
        let killer = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            // SAFETY: raise(3) with a signal whose handler only stores an atomic.
            unsafe { libc::raise(libc::SIGTERM) };
        });
        let t0 = Instant::now();
        let summary = run_guard_until(cfg, stop).unwrap();
        killer.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        assert_eq!(summary.watch_dir, base.display().to_string());
        let _ = fs::remove_dir_all(&base);
    }

    fn traps_cfg(base: &Path, www: &Path, ms_: u64) -> GuardConfig {
        // Keep the tripwire registry of deployed decoys out of the real profile.
        std::env::set_var("USN_HOME", base.join("usn_home"));
        let mut cfg = quiet_cfg(www);
        cfg.deploy_hwn_traps = true;
        cfg.duration = Some(Duration::from_millis(ms_));
        cfg
    }

    fn live_hits(summary: &GuardRunSummary) -> Vec<&GuardIncident> {
        summary.incidents.iter().filter(|i| i.code == "HWN_CANARY_LIVE_HIT").collect()
    }

    #[test]
    fn first_start_does_not_report_its_own_fresh_traps() {
        let base = test_base("freshtraps");
        // Canonical, as the OS reports event paths (macOS temp dirs sit behind /var -> /private/var).
        fs::create_dir_all(base.join("www")).unwrap();
        let www = fs::canonicalize(base.join("www")).unwrap();
        let summary = run_guard(traps_cfg(&base, &www, 1500)).unwrap();
        assert!(live_hits(&summary).is_empty(), "{:?}", summary.incidents);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn metadata_change_on_an_old_untouched_trap_is_a_live_hit() {
        use std::os::unix::fs::PermissionsExt;
        let base = test_base("oldtrap");
        fs::create_dir_all(base.join("www")).unwrap();
        let www = fs::canonicalize(base.join("www")).unwrap();
        // Traps from an earlier run, deployed an hour ago.
        let mut manifest = usn_hwn::deploy_traps(&www).unwrap();
        for t in &mut manifest.traps {
            t.deployed_at = Utc::now() - chrono::Duration::hours(1);
        }
        fs::write(www.join(".usn_hwn_traps.json"), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        let trap = PathBuf::from(&manifest.traps[0].path);
        let t = trap.clone();
        let intruder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            // Content unchanged: only the mode changes, as with chmod/touch by an intruder.
            fs::set_permissions(&t, fs::Permissions::from_mode(0o600)).unwrap();
        });
        let summary = run_guard(traps_cfg(&base, &www, 3000)).unwrap();
        intruder.join().unwrap();
        let hits = live_hits(&summary);
        let name = trap.file_name().unwrap().to_str().unwrap();
        assert!(hits.iter().any(|i| i.target.ends_with(name)), "{:?}", summary.incidents);
        let _ = fs::remove_dir_all(&base);
    }
}
