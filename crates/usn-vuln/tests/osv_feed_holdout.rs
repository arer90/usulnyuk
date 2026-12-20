//! Holdout for intel-feed advisories (OSV ranges). Written before the matcher.
//! A finding must come from the feed passed in, never from the built-in list.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use usn_vuln::{audit_directory_with_feed, version_affected, FeedAdvisory};

fn adv(id: &str, eco: &str, pkg: &str, affected: &str, sev: &str) -> FeedAdvisory {
    FeedAdvisory {
        id: id.into(),
        ecosystem: eco.into(),
        package: pkg.into(),
        affected: affected.into(),
        severity: sev.into(),
        summary: format!("{id} test advisory"),
        remediation: "upgrade".into(),
    }
}

fn tempdir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "usn_vuln_holdout_{}_{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn ids(feed: &[FeedAdvisory], files: &[(&str, &str)]) -> Vec<String> {
    let dir = tempdir();
    for (name, body) in files {
        fs::write(dir.as_path().join(name), body).unwrap();
    }
    let mut out: Vec<String> = audit_directory_with_feed(dir.as_path(), false, feed)
        .findings
        .into_iter()
        .filter(|f| f.category.starts_with("dependency-cve"))
        .map(|f| f.id)
        .collect();
    out.sort();
    out
}

#[test]
fn ranges_compare_versions_numerically() {
    assert!(version_affected("osv:>=0,<3.1.3", "3.1.2"));
    assert!(!version_affected("osv:>=0,<3.1.3", "3.1.3"));
    // A string comparison would call 3.1.10 older than 3.1.3.
    assert!(!version_affected("osv:>=0,<3.1.3", "3.1.10"));
    assert!(version_affected("osv:>=1.2.0,<=1.4.0", "1.4.0"));
    assert!(!version_affected("osv:>=1.2.0,<=1.4.0", "1.4.1"));
    assert!(!version_affected("osv:>=1.2.0,<=1.4.0", "1.1.9"));
}

#[test]
fn several_ranges_and_exact_versions() {
    let spec = "osv:>=0.1.0,<0.1.5;>=0.2.0,<0.2.3;=0.9.9";
    assert!(version_affected(spec, "0.1.4"));
    assert!(!version_affected(spec, "0.1.7"));
    assert!(version_affected(spec, "0.2.1"));
    assert!(!version_affected(spec, "0.2.3"));
    assert!(version_affected(spec, "0.9.9"));
    assert!(!version_affected(spec, "0.9.10"));
}

#[test]
fn prereleases_sort_before_their_release() {
    assert!(version_affected("osv:>=0,<2.0.0", "2.0.0-rc.1"));
    assert!(version_affected("osv:>=0,<2.0.0", "2.0.0rc1"));
    assert!(!version_affected("osv:>=0,<2.0.0", "2.0.0.post1"));
    assert!(!version_affected("osv:>=0,<1.0.1", "1.0.1"));
    assert!(version_affected("osv:>=0,<1.0.1", "1.0.1a1"));
}

#[test]
fn legacy_prefix_specs_still_match() {
    assert!(version_affected("0.6.", "0.6.3"));
    assert!(!version_affected("0.6.", "0.7.0"));
}

#[test]
fn feed_flags_pinned_python_with_normalized_names() {
    let feed = [
        adv("GHSA-JINJA", "python", "jinja2", "osv:>=0,<3.1.3", "MEDIUM"),
        adv("GHSA-CORS", "python", "flask-cors", "osv:>=0,<4.0.1", "HIGH"),
    ];
    let got = ids(
        &feed,
        &[("requirements.txt", "Jinja2==3.1.2\nFlask_Cors==3.0.0\nrequests>=2.0\n")],
    );
    assert_eq!(got, vec!["GHSA-CORS", "GHSA-JINJA"]);
}

#[test]
fn feed_ignores_fixed_and_unpinned_python() {
    let feed = [adv("GHSA-JINJA", "python", "jinja2", "osv:>=0,<3.1.3", "MEDIUM")];
    // 3.1.3 is the fix; `>=` is a lower bound, not the installed version.
    assert!(ids(&feed, &[("requirements.txt", "jinja2==3.1.3\n")]).is_empty());
    assert!(ids(&feed, &[("requirements.txt", "jinja2>=3.0\n")]).is_empty());
}

#[test]
fn feed_flags_malicious_npm_package_at_any_version() {
    let feed = [adv("MAL-2026-1", "npm", "evil-pkg", "osv:>=0", "CRITICAL")];
    let lock = r#"{"packages":{"":{},"node_modules/evil-pkg":{"version":"9.9.9"},"node_modules/left-pad":{"version":"1.3.0"}}}"#;
    assert_eq!(ids(&feed, &[("package-lock.json", lock)]), vec!["MAL-2026-1"]);
}

#[test]
fn feed_flags_cargo_lock_in_second_range_only() {
    let feed = [adv("RUSTSEC-2026-0001", "cargo", "smallvec", "osv:>=0.1.0,<0.1.5;>=0.2.0,<0.2.3", "HIGH")];
    let lock = |v: &str| format!("version = 3\n\n[[package]]\nname = \"smallvec\"\nversion = \"{v}\"\n");
    assert_eq!(ids(&feed, &[("Cargo.lock", &lock("0.2.1"))]), vec!["RUSTSEC-2026-0001"]);
    assert!(ids(&feed, &[("Cargo.lock", &lock("0.1.7"))]).is_empty());
}

#[test]
fn feed_severity_is_used() {
    let feed = [adv("MAL-2026-2", "npm", "evil-pkg", "osv:>=0", "CRITICAL")];
    let dir = tempdir();
    fs::write(
        dir.as_path().join("package-lock.json"),
        r#"{"packages":{"node_modules/evil-pkg":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
    let rep = audit_directory_with_feed(dir.as_path(), false, &feed);
    let f = rep.findings.iter().find(|f| f.id == "MAL-2026-2").unwrap();
    assert_eq!(f.severity, usn_vuln::Severity::Critical);
}
