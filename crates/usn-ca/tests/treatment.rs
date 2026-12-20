//! Treatment must be reversible: quarantine then restore gives back the same bytes and
//! permissions, and restore never overwrites a file that appeared in the meantime.

use std::fs;
use usn_crypto::CryptoTier;
use usn_sbk::QuarantineVault;

#[test]
fn quarantine_restore_roundtrip_keeps_bytes_and_mode_and_never_overwrites() {
    let base = std::env::temp_dir().join(format!("usn_ca_treat_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let target = base.join("run.sh");
    let body = usn_sbk::fixtures::php_webshell(usn_sbk::fixtures::PhpSample::SystemGet);
    fs::write(&target, &body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o750)).unwrap();
    }

    let vault = QuarantineVault::open_with_local_key(base.join("vault"), CryptoTier::StandardAes).unwrap();
    let rec = vault.quarantine_file(&target, "test").unwrap();
    assert!(!target.exists());

    // A new file at the same path must not be clobbered.
    fs::write(&target, b"new legitimate file").unwrap();
    assert!(vault.restore_item(&rec.id).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"new legitimate file");
    fs::remove_file(&target).unwrap();

    vault.restore_item(&rec.id).unwrap();
    assert_eq!(fs::read(&target).unwrap(), body);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o7777, 0o750);
    }
    let _ = fs::remove_dir_all(&base);
}
