use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use usn_ca::{exit_code, scan, Report, ScanOptions, Severity, TargetOs};
use usn_crypto::CryptoTier;
use usn_sbk::{QuarantineVault, SbkScanner};

/// Portable compromise assessment. `scan` only reads; `quarantine` moves detected files
/// into an encrypted vault that `restore` can undo.
#[derive(Parser)]
#[command(name = "usn-ca", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Read persistence points, history and accounts; write report.json and report.md.
    Scan {
        /// Filesystem root to inspect (a mounted disk image, for example).
        #[arg(long, default_value = "/")]
        root: PathBuf,
        /// linux or macos; defaults to this machine.
        #[arg(long)]
        os: Option<String>,
        /// Report folder; defaults to ./usn-ca-report-<time>.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Move files that a report found malicious into the vault (asks per file unless --yes).
    Quarantine {
        #[arg(long)]
        report: PathBuf,
        #[arg(long, default_value = "usn-ca-quarantine")]
        vault: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    /// Put a quarantined file back where it was.
    Restore {
        id: String,
        #[arg(long, default_value = "usn-ca-quarantine")]
        vault: PathBuf,
    },
    /// List what the vault holds.
    List {
        #[arg(long, default_value = "usn-ca-quarantine")]
        vault: PathBuf,
    },
}

fn main() {
    let code = match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("usn-ca: {e:#}");
            3
        }
    };
    std::process::exit(code);
}

fn run() -> Result<i32> {
    match Cli::parse().cmd {
        Cmd::Scan { root, os, out } => {
            let os = match os.as_deref() {
                Some("linux") => TargetOs::Linux,
                Some("macos") => TargetOs::Macos,
                Some(o) => bail!("unknown --os {o}; use linux or macos"),
                None => TargetOs::current().context("this OS is not supported yet; pass --os with --root")?,
            };
            let report = scan(&ScanOptions { root, os });
            let out = out.unwrap_or_else(|| PathBuf::from(format!("usn-ca-report-{}", report.scanned_at.format("%Y%m%dT%H%M%SZ"))));
            std::fs::create_dir_all(&out)?;
            std::fs::write(out.join("report.json"), serde_json::to_vec_pretty(&report)?)?;
            std::fs::write(out.join("report.md"), markdown(&report))?;
            let code = exit_code(&report);
            println!("{}", summary_line(&report, code));
            println!("report: {}", out.display());
            Ok(code)
        }
        Cmd::Quarantine { report, vault, yes } => quarantine(&report, &vault, yes),
        Cmd::Restore { id, vault } => {
            let v = QuarantineVault::open_with_local_key(&vault, CryptoTier::StandardAes)?;
            let p = v.restore_item(&id)?;
            println!("restored {}", p.display());
            Ok(0)
        }
        Cmd::List { vault } => {
            let mut any = false;
            if let Ok(rd) = std::fs::read_dir(&vault) {
                let mut metas: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with(".meta.json")).collect();
                metas.sort();
                for m in metas {
                    let rec: usn_sbk::QuarantineRecord = serde_json::from_slice(&std::fs::read(&m)?)?;
                    println!("{}\t{}\t{}", rec.id, rec.original_path, rec.reason);
                    any = true;
                }
            }
            if !any {
                println!("vault is empty");
            }
            Ok(0)
        }
    }
}

fn quarantine(report: &Path, vault: &Path, yes: bool) -> Result<i32> {
    let r: Report = serde_json::from_slice(&std::fs::read(report).context("reading report")?)?;
    let targets: Vec<_> = r.findings.iter().filter_map(|f| f.quarantine_target.as_ref().map(|t| (f, t))).collect();
    if targets.is_empty() {
        println!("nothing to quarantine: the report lists no detected files");
        return Ok(0);
    }
    let v = QuarantineVault::open_with_local_key(vault, CryptoTier::StandardAes)?;
    let scanner = SbkScanner::new();
    let stdin = std::io::stdin();
    let mut moved = 0;
    for (f, t) in targets {
        let path = Path::new(t);
        // Re-check now: the file may have changed, and an edited report must not be able
        // to move arbitrary files.
        if !path.is_file() || scanner.scan_file(path).is_empty() {
            println!("skip {t}: no longer detected");
            continue;
        }
        if !yes {
            print!("quarantine {t} ({})? [y/N] ", f.id);
            std::io::stdout().flush()?;
            let mut line = String::new();
            stdin.lock().read_line(&mut line)?;
            if !line.trim().eq_ignore_ascii_case("y") {
                continue;
            }
        }
        let rec = v.quarantine_file(path, &f.id)?;
        println!("quarantined {t} as {} (undo: usn-ca restore {} --vault {})", rec.id, rec.id, vault.display());
        moved += 1;
    }
    println!("{moved} file(s) moved to {}", vault.display());
    Ok(0)
}

fn summary_line(r: &Report, code: i32) -> String {
    let n = |s: Severity| r.findings.iter().filter(|f| f.severity == s).count();
    let verdict = match code {
        0 => "no findings",
        1 => "FINDINGS - review report.md",
        _ => "no findings, but some sources could not be read (run as root for a verdict)",
    };
    format!("usn-ca: {verdict} (high {}, medium {}, low {}, info {}; {} sources read, {} unreadable)", n(Severity::High), n(Severity::Medium), n(Severity::Low), n(Severity::Info), r.coverage.read.len(), r.coverage.denied.len())
}

fn markdown(r: &Report) -> String {
    let mut s = format!("# usn-ca report\n\n- tool: {}\n- os: {:?}\n- scanned: {}\n- result: {}\n\n## Findings\n\n", r.tool, r.os, r.scanned_at, summary_line(r, exit_code(r)));
    if r.findings.is_empty() {
        s.push_str("None.\n");
    }
    for (i, f) in r.findings.iter().enumerate() {
        let loc = f.line.map(|l| format!("{}:{l}", f.path)).unwrap_or_else(|| f.path.clone());
        s.push_str(&format!("{}. **{:?}** `{}` ({}, {}) at `{loc}`\n   {}\n", i + 1, f.severity, f.id, f.question, f.attack, f.detail));
        if f.quarantine_target.is_some() {
            s.push_str("   Can be quarantined: `usn-ca quarantine --report report.json`\n");
        }
    }
    s.push_str("\n## Coverage\n\n");
    s.push_str(&format!("Read {} sources (hashes in report.json).\n", r.coverage.read.len()));
    if !r.coverage.denied.is_empty() {
        s.push_str("\nCould not read (run as root to include):\n");
        for d in &r.coverage.denied {
            s.push_str(&format!("- `{d}`\n"));
        }
    }
    s.push_str("\n## Limits\n\n- Only persistence points, shell history and account files are read; logs and memory are not.\n- History can be edited or cleared by an attacker; an empty history proves nothing.\n- A kernel rootkit can hide files from any tool running on the same system.\n");
    s
}
