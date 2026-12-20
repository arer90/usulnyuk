//! End to end: a pack carrying an OSV range, applied with `intel update` and no `--db`,
//! makes `vuln audit` flag a pinned dependency through the feed (not the built-in list).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn usn(home: &Path, args: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_usn"))
        .args(args)
        .env("USN_HOME", home)
        .env("USN_KEY_PASSPHRASE", "test-only-passphrase")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "usn {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn applied_osv_feed_drives_vuln_audit() {
    let root: PathBuf = std::env::temp_dir().join(format!("usn_intel_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let (home, work, proj) = (root.join("home"), root.join("work"), root.join("proj"));
    for d in [&home, &work, &proj] {
        fs::create_dir_all(d).unwrap();
    }

    // Publisher side: key, feed DB with one OSV-range advisory, signed pack.
    let key = work.join("pub");
    usn(&home, &["keygen", "--out", s(&key)]);
    let osv = work.join("osv.json");
    fs::write(
        &osv,
        r#"[{"cve_id":"GHSA-e2e-test","ecosystem":"python","package":"jinja2","affected_prefix":"osv:>=0,<3.1.3","severity":"HIGH","summary":"e2e","remediation":"upgrade to 3.1.3"}]"#,
    )
    .unwrap();
    let feed_db = work.join("feed.db");
    usn(&home, &["intel", "compile-feed", "--db", s(&feed_db), "--osv-json", s(&osv), "--out", s(&work.join("x.usndb"))]);
    let pack = work.join("p.usnpack");
    usn(
        &home,
        &["intel", "export-pack", "--db", s(&feed_db), "--out", s(&pack), "--signing-key", s(&work.join("pub.key.json"))],
    );

    // Client side: no --db, so the pack lands in $USN_HOME/intel.
    usn(&home, &["intel", "update", "--from", s(&pack), "--pinned-key", s(&work.join("pub.pub.json"))]);
    assert!(home.join("intel").join("usulnyuk.db").is_file());

    fs::write(proj.join("requirements.txt"), "jinja2==3.1.2\n").unwrap();
    let out = usn(&home, &["vuln", "audit", s(&proj)]);
    let rep: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<&str> = rep["findings"].as_array().unwrap().iter().filter_map(|f| f["id"].as_str()).collect();
    assert!(ids.contains(&"GHSA-e2e-test"), "findings: {ids:?}");

    // The fixed version is clean.
    fs::write(proj.join("requirements.txt"), "jinja2==3.1.3\n").unwrap();
    let out = usn(&home, &["vuln", "audit", s(&proj)]);
    let rep: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!rep["findings"].as_array().unwrap().iter().any(|f| f["id"] == "GHSA-e2e-test"));
    let _ = fs::remove_dir_all(&root);
}
