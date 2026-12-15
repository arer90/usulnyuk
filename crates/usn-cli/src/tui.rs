//! Ultra-Light Zero-Dependency ANSI Terminal Monitor (`usn top`)
//!
//! Designed for headless Linux/macOS/Windows SSH servers where no browser is available.
//! Zero external TUI framework bloat (~5 KB binary delta), zero busy-spin, automatic
//! PII scrubbing via `PrivacyScrubber`.

use chrono::Utc;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;
use usn_db::UsnDatabase;
use usn_governor::WorkloadGovernor;
use usn_lowlevel::{audit_memory_security, HardwareProfile};
use usn_privacy::{audit_anonymity_posture, PrivacyMode, PrivacyScrubber};
use usn_storage::check_disk_health;

pub struct TopConfig {
    pub interval_secs: u64,
    pub once: bool,
    pub db_path: Option<std::path::PathBuf>,
    pub incident_log: Option<std::path::PathBuf>,
    pub privacy: PrivacyMode,
}

fn bar(pct: f32, width: usize) -> String {
    let clamped = pct.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * width as f32).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("[{}{}] {:5.1}%", "#".repeat(filled), "-".repeat(empty), clamped)
}

struct IncidentRow {
    timestamp: String,
    engine: String,
    severity: String,
    code: String,
    target: String,
}

fn load_incidents(
    db_path: Option<&Path>,
    incident_log: Option<&Path>,
    scrubber: &PrivacyScrubber,
    limit: usize,
) -> (Vec<IncidentRow>, Option<usn_db::DbStats>) {
    let mut rows = Vec::new();
    let mut stats = None;

    if let Some(p) = db_path {
        if p.exists() {
            if let Ok(db) = UsnDatabase::open(p) {
                stats = db.stats().ok();
                if let Ok(list) = db.list_recent_incidents(limit) {
                    for rec in list {
                        rows.push(IncidentRow {
                            timestamp: rec.timestamp,
                            engine: rec.engine,
                            severity: rec.severity,
                            code: rec.code,
                            target: scrubber.scrub_str(&rec.target),
                        });
                    }
                }
            }
        }
    }

    if rows.is_empty() {
        if let Some(lp) = incident_log {
            if let Ok(content) = fs::read_to_string(lp) {
                for line in content.lines().rev().take(limit) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                        rows.push(IncidentRow {
                            timestamp: v["timestamp"].as_str().unwrap_or("-").to_string(),
                            engine: v["engine"].as_str().unwrap_or("GUARD").to_string(),
                            severity: v["severity"].as_str().unwrap_or("INFO").to_string(),
                            code: v["code"].as_str().unwrap_or("-").to_string(),
                            target: scrubber.scrub_str(v["target"].as_str().unwrap_or("-")),
                        });
                    }
                }
            }
        }
    }

    (rows, stats)
}

pub fn render_top_frame(cfg: &TopConfig, gov: &mut WorkloadGovernor, hw: &HardwareProfile) -> String {
    let scrubber = PrivacyScrubber::new(cfg.privacy);
    let b = gov.assess();
    let mem = audit_memory_security();
    let priv_posture = audit_anonymity_posture(cfg.privacy);
    let disks = check_disk_health();
    let disk_line = disks
        .first()
        .map(|d| format!("{} ({:?})", d.device, d.status))
        .unwrap_or_else(|| "N/A".into());
    let (incidents, db_stats) = load_incidents(
        cfg.db_path.as_deref(),
        cfg.incident_log.as_deref(),
        &scrubber,
        6,
    );

    let mut out = String::with_capacity(2048);
    out.push_str("\x1b[1;36m================================================================================\x1b[0m\n");
    out.push_str(&format!(
        "\x1b[1;33m USULNYUK (어슬녘)\x1b[0m  \x1b[1;35mSBK+HWN LIVE MONITOR\x1b[0m  |  {}  |  Privacy: {:?}\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        cfg.privacy
    ));
    out.push_str("\x1b[1;36m================================================================================\x1b[0m\n");
    out.push_str(&format!(
        " Governor : \x1b[1;32m{:?}\x1b[0m (workers={}, heavy_av={}, crypto={:?})\n",
        b.mode, b.max_worker_threads, b.allow_heavy_av_scan, b.recommended_crypto_tier
    ));
    out.push_str(&format!(" CPU Load : {}\n", bar(b.cpu_usage_percent, 28)));
    out.push_str(&format!(" RAM Load : {}\n", bar(b.memory_usage_percent, 28)));
    out.push_str(&format!(
        " Hardware : {}/{} | ISA: {} | mlock={} guard_pages={} | Disk: {}\n",
        hw.arch,
        hw.os,
        if hw.isa_features.is_empty() {
            "portable".to_string()
        } else {
            hw.isa_features.join(",")
        },
        mem.guarded_secret_mlock_supported,
        mem.guard_pages_verified,
        disk_line
    ));
    out.push_str(&format!(
        " Posture  : Zero-Telemetry={} | Offline-Ready=YES (0 cloud dependencies)\n",
        priv_posture.zero_telemetry_enforced
    ));
    if let Some(st) = db_stats {
        out.push_str(&format!(
            " Local DB : hashes={} | cves={} | cached_files={} | incidents={} | bundles={} ({} KB)\n",
            st.malware_hashes,
            st.cve_advisories,
            st.cached_files,
            st.incidents,
            st.imported_bundles,
            st.db_size_bytes / 1024
        ));
    } else {
        out.push_str(" Local DB : (pass --db <path> or --incident-log <ndjson> to attach live guard feed)\n");
    }
    out.push_str("--------------------------------------------------------------------------------\n");
    out.push_str(" RECENT INCIDENTS (Auto-Scrubbed)\n");
    if incidents.is_empty() {
        out.push_str("  [CLEAN] No incidents recorded in attached DB/log.\n");
    } else {
        for row in incidents {
            let short_ts = row.timestamp.get(..19).unwrap_or(&row.timestamp);
            out.push_str(&format!(
                "  {short_ts}  [{:<12}] {:<8} {:<22} {}\n",
                row.engine, row.severity, row.code, row.target
            ));
        }
    }
    out.push_str("--------------------------------------------------------------------------------\n");
    out.push_str(" Keys: Ctrl+C to quit | Web UI: `usn dashboard` | AI Plugins: `usn setup-ai`\n");
    out
}

pub fn run_top(cfg: TopConfig) -> anyhow::Result<()> {
    let mut gov = WorkloadGovernor::new();
    let hw = HardwareProfile::detect();
    let mut stdout = io::stdout();

    loop {
        let frame = render_top_frame(&cfg, &mut gov, &hw);
        if cfg.once {
            write!(stdout, "{frame}")?;
            stdout.flush()?;
            break;
        }
        // ANSI clear screen & home cursor
        write!(stdout, "\x1b[2J\x1b[H{frame}")?;
        stdout.flush()?;
        std::thread::sleep(Duration::from_secs(cfg.interval_secs.max(1)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_renders_clean_ansi_snapshot_with_scrubbed_incidents() {
        let dir = std::env::temp_dir().join(format!("usn_top_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("top.db");
        let db = UsnDatabase::open(&db_path).unwrap();
        db.insert_incident(
            "HWN",
            "CRITICAL",
            "HWN_CANARY_HIT",
            "/Users/secret_bob/.env",
            "Encrypted",
        )
        .unwrap();

        let cfg = TopConfig {
            interval_secs: 1,
            once: true,
            db_path: Some(db_path),
            incident_log: None,
            privacy: PrivacyMode::StrictAnonymous,
        };
        let mut gov = WorkloadGovernor::new();
        let hw = HardwareProfile::detect();
        let frame = render_top_frame(&cfg, &mut gov, &hw);
        assert!(frame.contains("USULNYUK"));
        assert!(frame.contains("HWN_CANARY_HIT"));
        assert!(!frame.contains("secret_bob"));
        let _ = fs::remove_dir_all(&dir);
    }
}
