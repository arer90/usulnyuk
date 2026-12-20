//! Unified Role-Based Auto-Launcher (`usn start`, `usn easy`, `usn dev`, `usn server`, `usn ai`)
//!
//! Eliminates manual flag juggling across 4 distinct personas while preserving Usulnyuk's
//! ultra-light, zero-interference, zero-telemetry guarantees:
//! - `Easy`   (`usn start` / `usn easy`)   : Non-expert 1-click guard + traffic-light UI + safe AI detect
//! - `Dev`    (`usn dev`)                  : Workspace scan (AV/YARA/CVE/Pickle) + coding-AI safe guard
//! - `Server` (`usn server`)               : Headless zero-UI enforce daemon + PQC Golden Anchor + watchdog
//! - `Ai`     (`usn ai`)                   : AI/ML & Agent shield (OWASP 12/12 drill + MCP/OpenAPI/SSE console)

use crate::setup_ai::detect_installed_ai_clients;
#[cfg(feature = "mcp")]
use crate::setup_ai::{run_setup_ai, AiTarget, SetupAiOptions};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use usn_crypto::HybridSigningKeypair;
#[cfg(feature = "dashboard")]
use usn_dashboard::{serve_dashboard, DashboardConfig};
use usn_db::UsnDatabase;
use usn_governor::WorkloadGovernor;
use usn_guard::{
    run_guard,
    webhook::{WebhookConfig, WebhookFormat},
    GuardConfig, GuardMode,
};
use usn_hwn::redteam::{run_purple_team_drill, RedTeamCategory};
use usn_lowlevel::{apply_low_interference_priority, HardwareProfile};
#[cfg(feature = "dashboard")]
use usn_mcp::McpScope;
use usn_privacy::PrivacyMode;
use usn_sbk::SbkScanner;
use usn_selfprotect::{
    generate_launchd_watchdog_plist, generate_systemd_watchdog_unit, harden_process_memory,
    seal_golden_anchor,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LaunchProfile {
    Easy,
    Dev,
    Server,
    Ai,
}

impl LaunchProfile {
    pub fn label(self) -> &'static str {
        match self {
            LaunchProfile::Easy => "EASY (Non-Expert Auto Shield)",
            LaunchProfile::Dev => "DEV (Developer Workspace & Code/Model Guard)",
            LaunchProfile::Server => "SERVER (Headless Production Enforce Daemon)",
            LaunchProfile::Ai => "AI (ML Model & Agentic AI Security Shield)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LaunchOptions {
    pub profile: LaunchProfile,
    pub watch_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub bind_addr: String,
    pub link_ai: bool,
    #[cfg_attr(not(feature = "dashboard"), allow(dead_code))]
    pub open_ui: bool,
    pub check_only: bool,
    pub duration_secs: Option<u64>,
    pub alert_webhook: Option<String>,
    pub home_override: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LaunchReport {
    pub profile: LaunchProfile,
    pub state_dir: String,
    pub watch_dir: String,
    pub db_path: String,
    pub incident_log: String,
    pub guard_mode: GuardMode,
    pub dashboard_url: Option<String>,
    pub detected_ai_clients: Vec<String>,
    pub ai_clients_linked: usize,
    pub initial_scan_detections: usize,
    pub vuln_findings: usize,
    pub redteam_score: Option<String>,
    pub watchdog_template: Option<String>,
    pub guard_incidents_recorded: usize,
    pub check_only: bool,
}

fn default_home(override_home: Option<&Path>) -> PathBuf {
    if let Some(h) = override_home {
        return h.to_path_buf();
    }
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(".")
}

fn default_watch_dir(profile: LaunchProfile, home: &Path, state_dir: &Path) -> PathBuf {
    match profile {
        LaunchProfile::Easy => {
            let docs = home.join("Documents");
            if docs.is_dir() {
                docs
            } else {
                state_dir.join("protected")
            }
        }
        LaunchProfile::Dev => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        LaunchProfile::Server => {
            for candidate in ["/srv", "/var/www"] {
                let p = Path::new(candidate);
                if p.is_dir() {
                    return p.to_path_buf();
                }
            }
            state_dir.join("protected")
        }
        LaunchProfile::Ai => std::env::current_dir().unwrap_or_else(|_| state_dir.join("ai_watch")),
    }
}

#[cfg_attr(not(feature = "dashboard"), allow(dead_code))]
fn open_browser_best_effort(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

pub fn run_profile(opts: LaunchOptions) -> anyhow::Result<LaunchReport> {
    let home = default_home(opts.home_override.as_deref());
    let state_dir = opts
        .state_dir
        .clone()
        .unwrap_or_else(|| home.join(".usulnyuk"));
    fs::create_dir_all(&state_dir)?;

    let db_path = state_dir.join("usulnyuk.db");
    let incident_log = state_dir.join("incidents.ndjson");
    let watch_dir = opts
        .watch_dir
        .clone()
        .unwrap_or_else(|| default_watch_dir(opts.profile, &home, &state_dir));
    fs::create_dir_all(&watch_dir)?;

    // 1. Tier-0 Self-Protect & Low-Interference OS Throttle
    let _ = harden_process_memory(false);
    let _ = apply_low_interference_priority(10);
    let hw = HardwareProfile::detect();

    // 2. Auto-initialize embedded SQLite DB (zero external DB server)
    let mut db = UsnDatabase::open(&db_path)?;
    if db.stats()?.malware_hashes == 0 {
        db.seed_defaults()?;
    }

    // 3. Detect installed AI clients safely (read-only probe)
    let detected = detect_installed_ai_clients(opts.home_override.as_deref())?;
    let detected_names: Vec<String> = detected
        .iter()
        .filter(|c| c.detected)
        .map(|c| c.target.clone())
        .collect();

    // 4. Optional auto-link ONLY detected AI clients (always readonly + strict privacy!)
    #[cfg_attr(not(feature = "mcp"), allow(unused_mut))]
    let mut ai_clients_linked = 0usize;
    if opts.link_ai && !cfg!(feature = "mcp") {
        eprintln!("  AI auto-link skipped: this usn build has no `mcp` feature.");
    }
    #[cfg(feature = "mcp")]
    if opts.link_ai {
        let exe_str = std::env::current_exe()
            .ok()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "usn".into());
        let target = match opts.profile {
            LaunchProfile::Dev => AiTarget::All,
            LaunchProfile::Ai => AiTarget::All,
            LaunchProfile::Easy => AiTarget::All,
            LaunchProfile::Server => AiTarget::Skill,
        };
        let setup = run_setup_ai(SetupAiOptions {
            target,
            scope: "readonly".into(),
            privacy: "strict".into(),
            dry_run: false,
            usn_bin: exe_str,
            home_override: opts.home_override.clone(),
            detected_only: true,
        })?;
        ai_clients_linked = setup.actions.len();
    }

    // 5. Profile-specific pre-flight checks & hardening
    let mut initial_scan_detections = 0usize;
    let mut vuln_findings = 0usize;
    let mut redteam_score = None;
    let mut watchdog_template = None;
    let mut self_anchor_dir = None;
    let mut self_target_file = None;

    let mut gov = WorkloadGovernor::new();
    let budget = gov.assess();

    match opts.profile {
        LaunchProfile::Easy => {
            // Fast baseline self-check without slowing down startup
            let rep = SbkScanner::new().scan_directory_with_db(
                &watch_dir,
                budget.max_worker_threads,
                &db,
            );
            initial_scan_detections = rep.detections.len();
        }
        LaunchProfile::Dev => {
            // Developer workspace scan (AV + YARA + PyTorch .pt/.pkl) + Offline CVE/Exposure Audit
            let rep = SbkScanner::new().scan_directory_with_db(
                &watch_dir,
                budget.max_worker_threads,
                &db,
            );
            initial_scan_detections = rep.detections.len();
            let feed = usn_intel::default_intel_dir()
                .and_then(|d| usn_intel::load_cve_feed(&d.join("usulnyuk.db")).ok())
                .unwrap_or_default();
            let v = usn_vuln::audit_directory_with_feed(&watch_dir, false, &feed);
            vuln_findings = v.findings.len();
        }
        LaunchProfile::Server => {
            // Headless production server: seal PQC Golden Anchor + generate OS watchdog templates
            let watchdog_dir = state_dir.join("watchdog");
            fs::create_dir_all(&watchdog_dir)?;
            let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/usn"));
            let exe_str = exe_path.display().to_string();
            let watch_str = watch_dir.display().to_string();

            let template_path = if cfg!(target_os = "macos") {
                let p = watchdog_dir.join("io.usulnyuk.guard.plist");
                fs::write(&p, generate_launchd_watchdog_plist(&exe_str, &watch_str))?;
                p
            } else {
                let p = watchdog_dir.join("usulnyuk-guard.service");
                fs::write(
                    &p,
                    generate_systemd_watchdog_unit(&exe_str, &watch_str, &state_dir.display().to_string()),
                )?;
                p
            };
            watchdog_template = Some(template_path.display().to_string());

            // Seal self Golden Anchor on first server init (non-destructive if already sealed)
            let anchor_dir = state_dir.join("golden_anchor");
            if !anchor_dir.join("anchor.manifest.json").exists() && exe_path.is_file() {
                if let Ok(signer) = HybridSigningKeypair::generate() {
                    let _ = seal_golden_anchor(&exe_path, &anchor_dir, &signer);
                }
            }
            if anchor_dir.join("anchor.manifest.json").exists() {
                self_anchor_dir = Some(anchor_dir);
                self_target_file = Some(exe_path);
            }
        }
        LaunchProfile::Ai => {
            // AI/ML & Agentic Shield: scan workspace models + verify 12/12 OWASP Agentic AI + MITRE drills
            let rep = SbkScanner::new().scan_directory_with_db(
                &watch_dir,
                budget.max_worker_threads,
                &db,
            );
            initial_scan_detections = rep.detections.len();
            let card = run_purple_team_drill(RedTeamCategory::All)?;
            redteam_score = Some(format!(
                "{}/{} ({:.0}%)",
                card.defended_count, card.total_scenarios, card.defense_rate_percent
            ));
        }
    }

    let guard_mode = match opts.profile {
        LaunchProfile::Server => GuardMode::Enforce,
        LaunchProfile::Easy | LaunchProfile::Dev | LaunchProfile::Ai => GuardMode::Freeze,
    };

    let want_dashboard = cfg!(feature = "dashboard") && opts.profile != LaunchProfile::Server;
    let dashboard_url = if want_dashboard {
        Some(format!("http://{}/", opts.bind_addr))
    } else {
        None
    };

    eprintln!(
        "=== Usulnyuk ({}) | {}/{} | Governor: {:?} ===",
        opts.profile.label(),
        hw.arch,
        hw.os,
        budget.mode
    );
    eprintln!(
        "  Watch: {} | DB: {} | Mode: {:?}",
        watch_dir.display(),
        db_path.display(),
        guard_mode
    );
    if !detected_names.is_empty() {
        eprintln!(
            "  Detected AI apps: {} (linked now: {} | tip: add `--link-ai` for safe readonly auto-connect)",
            detected_names.join(", "),
            ai_clients_linked
        );
    }

    let mut guard_incidents_recorded = 0usize;
    if !opts.check_only {
        #[cfg(feature = "dashboard")]
        if want_dashboard {
            let dash_bind = opts.bind_addr.clone();
            let dash_db = db_path.clone();
            let dash_log = incident_log.clone();
            let dash_token = std::env::var("USN_MCP_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty());
            std::thread::spawn(move || {
                let _ = serve_dashboard(DashboardConfig {
                    bind_addr: dash_bind,
                    bearer_token: dash_token,
                    privacy: PrivacyMode::StrictAnonymous,
                    mcp_scope: McpScope::Readonly,
                    allow_non_loopback: false,
                    public_demo: false,
                    db_path: Some(dash_db),
                    incident_log: Some(dash_log),
                });
            });
            if opts.open_ui {
                if let Some(url) = &dashboard_url {
                    open_browser_best_effort(url);
                }
            }
        }

        let webhook_cfg = opts.alert_webhook.map(|url| WebhookConfig {
            url,
            format: WebhookFormat::Auto,
            privacy: PrivacyMode::StrictAnonymous,
            bearer_token: std::env::var("USN_ALERT_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty()),
            min_severity: "CRITICAL".into(),
        });

        let summary = run_guard(GuardConfig {
            watch_dir: watch_dir.clone(),
            mode: guard_mode,
            deploy_hwn_traps: true,
            self_anchor_dir,
            self_target_file,
            incident_log: Some(incident_log.clone()),
            db_path: Some(db_path.clone()),
            alert_webhook: webhook_cfg,
            deny_debugger_attach: false,
            quarantine_dir: None,
            duration: opts.duration_secs.map(Duration::from_secs),
        })?;
        guard_incidents_recorded = summary.incidents_total;
    }

    Ok(LaunchReport {
        profile: opts.profile,
        state_dir: state_dir.display().to_string(),
        watch_dir: watch_dir.display().to_string(),
        db_path: db_path.display().to_string(),
        incident_log: incident_log.display().to_string(),
        guard_mode,
        dashboard_url,
        detected_ai_clients: detected_names,
        ai_clients_linked,
        initial_scan_detections,
        vuln_findings,
        redteam_score,
        watchdog_template,
        guard_incidents_recorded,
        check_only: opts.check_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_profiles_initialize_and_preflight_cleanly() {
        let base = std::env::temp_dir().join(format!("usn_launch_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let work = base.join("work");
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join("README.txt"), "safe content").unwrap();

        for profile in [
            LaunchProfile::Easy,
            LaunchProfile::Dev,
            LaunchProfile::Server,
            LaunchProfile::Ai,
        ] {
            let state = base.join(format!("state_{profile:?}"));
            let rep = run_profile(LaunchOptions {
                profile,
                watch_dir: Some(work.clone()),
                state_dir: Some(state.clone()),
                bind_addr: "127.0.0.1:0".into(),
                link_ai: profile == LaunchProfile::Ai,
                open_ui: false,
                check_only: true,
                duration_secs: None,
                alert_webhook: None,
                home_override: Some(fake_home.clone()),
            })
            .unwrap();
            assert!(Path::new(&rep.db_path).exists());
            assert!(rep.detected_ai_clients.iter().any(|c| c == "claude-code"));
            if profile == LaunchProfile::Server {
                assert!(rep.dashboard_url.is_none());
                assert!(rep.watchdog_template.is_some());
                assert_eq!(rep.guard_mode, GuardMode::Enforce);
            }
            if profile == LaunchProfile::Ai {
                assert_eq!(rep.redteam_score.as_deref(), Some("12/12 (100%)"));
                if cfg!(feature = "mcp") {
                    assert!(rep.ai_clients_linked >= 1);
                } else {
                    assert_eq!(rep.ai_clients_linked, 0);
                }
            }
        }

        // Unlock server golden anchor before temp cleanup
        let srv_anchor = base.join("state_Server").join("golden_anchor");
        if srv_anchor.exists() {
            let _ = usn_selfprotect::unlock_anchor_dir(&srv_anchor);
        }
        let _ = fs::remove_dir_all(&base);
    }
}
