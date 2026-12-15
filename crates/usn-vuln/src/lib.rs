//! Offline Vulnerability & Exposure Auditor (`usn-vuln`)
//!
//! Lightweight CVE & configuration scanner covering:
//! - Dependency manifests (`Cargo.lock`, `requirements.txt`, `package-lock.json`)
//! - Exposed AI/Server ports (Ollama, Jupyter, Ray, Redis, Docker daemon, Mongo, ES, MCP)
//! - Sensitive file permissions & SSH baseline hardening

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnFinding {
    pub id: String,
    pub category: String,
    pub severity: Severity,
    pub target: String,
    pub summary: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnAuditReport {
    pub scanned_path: String,
    pub findings: Vec<VulnFinding>,
    pub security_score: u8,
}

struct OfflineAdvisory {
    ecosystem: &'static str,
    package: &'static str,
    affected_prefix: &'static str,
    cve: &'static str,
    severity: Severity,
    summary: &'static str,
    remediation: &'static str,
}

/// Curated offline high-impact advisory index (expandable via signed offline JSON bundles).
const OFFLINE_ADVISORIES: &[OfflineAdvisory] = &[
    OfflineAdvisory {
        ecosystem: "python",
        package: "torch",
        affected_prefix: "2.5.",
        cve: "CVE-2025-32434",
        severity: Severity::Critical,
        summary: "PyTorch torch.load() unsafe deserialization RCE risk (use weights_only=True or .safetensors)",
        remediation: "Upgrade torch >= 2.6.0 and enforce weights_only=True / safetensors",
    },
    OfflineAdvisory {
        ecosystem: "python",
        package: "ray",
        affected_prefix: "2.6.",
        cve: "CVE-2023-48022",
        severity: Severity::Critical,
        summary: "ShadowRay unauthenticated remote code execution via Ray Jobs API",
        remediation: "Upgrade Ray >= 2.10+ and restrict port 8265 to loopback/VPN with auth",
    },
    OfflineAdvisory {
        ecosystem: "python",
        package: "gradio",
        affected_prefix: "4.",
        cve: "CVE-2024-47872",
        severity: Severity::High,
        summary: "Gradio file access / SSRF risk in older 4.x builds",
        remediation: "Upgrade Gradio to latest 5.x release and disable public share links",
    },
    OfflineAdvisory {
        ecosystem: "python",
        package: "langchain",
        affected_prefix: "0.0.",
        cve: "CVE-2023-36258",
        severity: Severity::Critical,
        summary: "Arbitrary code execution in legacy LangChain PALChain/eval helpers",
        remediation: "Upgrade LangChain >= 0.3+ and isolate agent tool execution",
    },
    OfflineAdvisory {
        ecosystem: "python",
        package: "mlflow",
        affected_prefix: "2.8.",
        cve: "CVE-2023-6977",
        severity: Severity::High,
        summary: "MLflow path traversal / arbitrary file read",
        remediation: "Upgrade MLflow >= 2.15+ and enable authentication",
    },
    OfflineAdvisory {
        ecosystem: "npm",
        package: "next",
        affected_prefix: "14.1.",
        cve: "CVE-2025-29927",
        severity: Severity::Critical,
        summary: "Next.js middleware authorization bypass via x-middleware-subrequest",
        remediation: "Upgrade Next.js to patched release (14.2.25+ / 15.2.3+)",
    },
    OfflineAdvisory {
        ecosystem: "npm",
        package: "lodash",
        affected_prefix: "4.17.1",
        cve: "CVE-2021-23337",
        severity: Severity::High,
        summary: "Lodash command injection via template function",
        remediation: "Upgrade lodash >= 4.17.21",
    },
    OfflineAdvisory {
        ecosystem: "cargo",
        package: "openssl",
        affected_prefix: "0.10.4",
        cve: "RUSTSEC-2023-0044",
        severity: Severity::High,
        summary: "Outdated OpenSSL binding with memory safety / TLS issues",
        remediation: "Upgrade openssl crate or prefer pure-Rust rustls / usn-crypto",
    },
];

const HIGH_RISK_LOCAL_PORTS: &[(u16, &str, Severity, &str)] = &[
    (2375, "Unencrypted Docker Daemon API", Severity::Critical, "Disable TCP 2375 or enforce mTLS on 2376"),
    (6379, "Redis", Severity::High, "Bind Redis to 127.0.0.1 and enforce ACL/requirepass"),
    (8265, "Ray AI Cluster Dashboard", Severity::Critical, "Restrict port 8265 to private VPN and enable auth"),
    (8888, "Jupyter Notebook / Lab", Severity::High, "Require token/password and bind to loopback only"),
    (9200, "Elasticsearch HTTP", Severity::High, "Enable TLS and X-Pack security"),
    (11434, "Ollama Local LLM API", Severity::Medium, "Verify OLLAMA_HOST is bound to 127.0.0.1 (not 0.0.0.0)"),
    (27017, "MongoDB", Severity::High, "Enable authentication and bind to loopback"),
];

pub fn audit_directory(root: &Path, check_local_ports: bool) -> VulnAuditReport {
    let mut findings = Vec::new();

    for entry in WalkDir::new(root)
        .max_depth(5)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy();
        match fname.as_ref() {
            "requirements.txt" => scan_requirements_txt(entry.path(), &mut findings),
            "package-lock.json" => scan_package_lock(entry.path(), &mut findings),
            "Cargo.lock" => scan_cargo_lock(entry.path(), &mut findings),
            ".env" | ".env.production" => check_secret_file_permissions(entry.path(), &mut findings),
            _ => {}
        }
    }

    // Check Linux/macOS sshd_config if readable
    let sshd = Path::new("/etc/ssh/sshd_config");
    if sshd.exists() {
        check_sshd_config(sshd, &mut findings);
    }

    if check_local_ports {
        scan_exposed_local_ports(&mut findings);
    }

    let penalty: u32 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
        })
        .sum();
    let score = 100u8.saturating_sub(penalty.min(100) as u8);

    VulnAuditReport {
        scanned_path: root.display().to_string(),
        findings,
        security_score: score,
    }
}

fn scan_requirements_txt(path: &Path, findings: &mut Vec<VulnFinding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let re = Regex::new(r"(?i)^([a-z0-9_\-]+)\s*[=~<>!]+\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(cap) = re.captures(trimmed) {
            let pkg = cap[1].to_lowercase();
            let ver = &cap[2];
            match_advisory("python", &pkg, ver, path, findings);
        }
    }
}

fn scan_package_lock(path: &Path, findings: &mut Vec<VulnFinding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        return;
    };
    if let Some(pkgs) = json.get("packages").and_then(|v| v.as_object()) {
        for (k, v) in pkgs {
            let pkg = k.rsplit("node_modules/").next().unwrap_or(k).to_lowercase();
            if let Some(ver) = v.get("version").and_then(|s| s.as_str()) {
                match_advisory("npm", &pkg, ver, path, findings);
            }
        }
    }
}

fn scan_cargo_lock(path: &Path, findings: &mut Vec<VulnFinding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    if let Some(pkgs) = val.get("package").and_then(|v| v.as_array()) {
        for p in pkgs {
            let name = p.get("name").and_then(|s| s.as_str()).unwrap_or("");
            let ver = p.get("version").and_then(|s| s.as_str()).unwrap_or("");
            match_advisory("cargo", &name.to_lowercase(), ver, path, findings);
        }
    }
}

fn match_advisory(
    ecosystem: &str,
    pkg: &str,
    ver: &str,
    path: &Path,
    findings: &mut Vec<VulnFinding>,
) {
    for adv in OFFLINE_ADVISORIES {
        if adv.ecosystem == ecosystem && adv.package == pkg && ver.starts_with(adv.affected_prefix)
        {
            findings.push(VulnFinding {
                id: adv.cve.to_string(),
                category: format!("dependency-cve:{ecosystem}"),
                severity: adv.severity,
                target: format!("{} ({}=={})", path.display(), pkg, ver),
                summary: adv.summary.to_string(),
                remediation: adv.remediation.to_string(),
            });
        }
    }
}

#[allow(clippy::ptr_arg)]
fn check_secret_file_permissions(
    #[allow(unused_variables)] path: &Path,
    #[allow(unused_variables)] findings: &mut Vec<VulnFinding>,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o044 != 0 {
                findings.push(VulnFinding {
                    id: "USN-PERM-001".into(),
                    category: "secret-exposure".into(),
                    severity: Severity::High,
                    target: path.display().to_string(),
                    summary: format!(
                        "Secret file is group/world-readable (mode {:o}) — easy target for AI agents & intruders",
                        mode
                    ),
                    remediation: format!("Run `chmod 600 {}` or cloak via `usn hwn cloak`", path.display()),
                });
            }
        }
    }
}

fn check_sshd_config(path: &Path, findings: &mut Vec<VulnFinding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("PermitRootLogin yes") {
            findings.push(VulnFinding {
                id: "USN-SSH-001".into(),
                category: "server-baseline".into(),
                severity: Severity::High,
                target: path.display().to_string(),
                summary: "SSH PermitRootLogin is enabled".into(),
                remediation: "Set `PermitRootLogin no` in /etc/ssh/sshd_config".into(),
            });
        }
        if trimmed.eq_ignore_ascii_case("PasswordAuthentication yes") {
            findings.push(VulnFinding {
                id: "USN-SSH-002".into(),
                category: "server-baseline".into(),
                severity: Severity::Medium,
                target: path.display().to_string(),
                summary: "SSH PasswordAuthentication is enabled (vulnerable to brute-force)".into(),
                remediation: "Use Ed25519 SSH keys and set `PasswordAuthentication no`".into(),
            });
        }
    }
}

fn scan_exposed_local_ports(findings: &mut Vec<VulnFinding>) {
    for &(port, svc, sev, rem) in HIGH_RISK_LOCAL_PORTS {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&addr, Duration::from_millis(25)).is_ok() {
            findings.push(VulnFinding {
                id: format!("USN-PORT-{port}"),
                category: "service-exposure".into(),
                severity: sev,
                target: format!("tcp:{port} ({svc})"),
                summary: format!("Sensitive AI/Server service `{svc}` is listening on port {port}"),
                remediation: rem.to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_vulnerable_ai_dependencies_offline() {
        let dir = std::env::temp_dir().join(format!("usn_vuln_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(
            dir.join("requirements.txt"),
            "torch==2.5.1\nray==2.6.3\nnumpy==1.26.4\n",
        )
        .unwrap();

        let report = audit_directory(&dir, false);
        assert!(report.findings.iter().any(|f| f.id == "CVE-2025-32434"));
        assert!(report.findings.iter().any(|f| f.id == "CVE-2023-48022"));
        assert!(report.security_score < 60);

        let _ = fs::remove_dir_all(&dir);
    }
}
