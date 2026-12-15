//! Linux `fanotify` Real-PID Tracking & Pre-Execution Blocking (`FAN_OPEN_EXEC_PERM` / `FAN_DENY`)
//!
//! On Linux 5.x+ servers with `CAP_SYS_ADMIN`:
//! - Intercepts binary execution BEFORE byte 0 runs (`FAN_OPEN_EXEC_PERM`) -> returns `FAN_DENY` to kernel
//!   if SBK detects malicious signature, webshell, or backdoored model loader.
//! - Captures the exact kernel `metadata.pid` on `FAN_CLOSE_WRITE` -> feeds into HWN Canary &
//!   Zero-Day Ransomware entropy detector -> immediately freezes the exact offending PID (`SIGSTOP`)!
//! - Automatically falls back to portable user-space watcher on non-Linux or unprivileged containers.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use usn_hwn::RansomwareDetector;
use usn_sbk::SbkScanner;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelDecision {
    Allow,
    /// Block execution BEFORE the kernel maps the binary (`FAN_DENY`).
    DenyPreExec { rule_id: String, detail: String },
    /// Immediately freeze the exact offending PID via `SIGSTOP`.
    FreezePid { pid: u32, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FanotifyCapability {
    pub platform: String,
    pub kernel_fanotify_supported: bool,
    pub pre_exec_blocking_ready: bool,
    pub note: String,
}

/// Evaluate a kernel-level execution or write event (with exact PID) against SBK + HWN engines.
/// Pure decision core — unit-tested across all platforms and called directly from the Linux `fanotify` loop.
pub fn evaluate_kernel_event(
    pid: u32,
    path: &Path,
    is_exec_perm: bool,
    scanner: &SbkScanner,
    ransom_detector: &mut RansomwareDetector,
) -> KernelDecision {
    // Never block or freeze our own PID or init
    if pid <= 1 || pid == std::process::id() {
        return KernelDecision::Allow;
    }

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    // 1. Any write/touch to an HWN canary -> instant Freeze on exact kernel PID!
    if !is_exec_perm
        && (fname.contains("USN_CANARY")
            || fname == ".env.prod.backup"
            || fname == "id_ed25519_prod_recovery.key"
            || fname == "zzz_ARCHIVE_BACKUP_FINAL.sql")
    {
        return KernelDecision::FreezePid {
            pid,
            reason: format!("Exact-PID HWN canary trip on {}", path.display()),
        };
    }

    // 2. Pre-execution permission check (`FAN_OPEN_EXEC_PERM`) -> `FAN_DENY` before execution starts!
    if is_exec_perm {
        let detections = scanner.scan_file(path);
        if let Some(first) = detections.first() {
            return KernelDecision::DenyPreExec {
                rule_id: first.rule_id.clone(),
                detail: first.detail.clone(),
            };
        }
        return KernelDecision::Allow;
    }

    // 3. Write event (`FAN_CLOSE_WRITE`) -> exact-PID zero-day ransomware burst/entropy check
    if let Ok(bytes) = fs::read(path) {
        if bytes.len() <= 2 * 1024 * 1024 {
            let dec = ransom_detector.observe_write(pid, path, &bytes);
            if dec.should_freeze {
                return KernelDecision::FreezePid {
                    pid,
                    reason: dec.reason,
                };
            }
        }
    }

    KernelDecision::Allow
}

/// Probe whether Linux kernel `fanotify` (`FAN_OPEN_EXEC_PERM`) is active on this host.
pub fn probe_fanotify_capability() -> FanotifyCapability {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            let fd = libc::fanotify_init(
                libc::FAN_CLOEXEC | libc::FAN_CLASS_CONTENT | libc::FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
            );
            if fd >= 0 {
                libc::close(fd);
                return FanotifyCapability {
                    platform: "linux".into(),
                    kernel_fanotify_supported: true,
                    pre_exec_blocking_ready: true,
                    note: "Linux fanotify FAN_OPEN_EXEC_PERM + exact-PID tracking ready (CAP_SYS_ADMIN active)".into(),
                };
            }
        }
        return FanotifyCapability {
            platform: "linux".into(),
            kernel_fanotify_supported: true,
            pre_exec_blocking_ready: false,
            note: "Linux kernel supports fanotify; run with CAP_SYS_ADMIN/root for FAN_OPEN_EXEC_PERM blocking (auto-falling back to inotify)".into(),
        };
    }

    #[cfg(not(target_os = "linux"))]
    {
        FanotifyCapability {
            platform: std::env::consts::OS.to_string(),
            kernel_fanotify_supported: false,
            pre_exec_blocking_ready: false,
            note: "Linux fanotify activates automatically on Linux Server builds; using native kqueue/ReadDirectoryChangesW here".into(),
        }
    }
}

/// Linux kernel `fanotify` enforcement loop (`FAN_OPEN_EXEC_PERM` + `FAN_CLOSE_WRITE` exact-PID freeze).
#[cfg(target_os = "linux")]
pub fn run_linux_fanotify_loop(
    mount_path: &Path,
    duration: Option<std::time::Duration>,
) -> anyhow::Result<usize> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::Instant;
    use usn_hwn::freeze_process;

    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLOEXEC | libc::FAN_CLASS_CONTENT | libc::FAN_NONBLOCK,
            (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
        )
    };
    if fd < 0 {
        anyhow::bail!(
            "fanotify_init failed (requires CAP_SYS_ADMIN): {}",
            std::io::Error::last_os_error()
        );
    }

    let cpath = CString::new(mount_path.as_os_str().as_bytes())?;
    let mask = libc::FAN_OPEN_EXEC_PERM | libc::FAN_CLOSE_WRITE;
    let rc = unsafe {
        libc::fanotify_mark(
            fd,
            libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
            mask,
            libc::AT_FDCWD,
            cpath.as_ptr(),
        )
    };
    if rc < 0 {
        unsafe { libc::close(fd) };
        anyhow::bail!(
            "fanotify_mark failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let scanner = SbkScanner::new();
    let mut ransom_detector = RansomwareDetector::default();
    let started = Instant::now();
    let mut events_handled = 0usize;
    let mut buf = [0u8; 8192];

    loop {
        if let Some(lim) = duration {
            if started.elapsed() >= lim {
                break;
            }
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            std::thread::sleep(std::time::Duration::from_millis(25));
            continue;
        }
        let mut offset = 0usize;
        let total = n as usize;
        let meta_size = std::mem::size_of::<libc::fanotify_event_metadata>();
        while offset + meta_size <= total {
            let meta: libc::fanotify_event_metadata = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata)
            };
            if meta.event_len == 0 {
                break;
            }
            if meta.fd >= 0 {
                let proc_link = format!("/proc/self/fd/{}", meta.fd);
                let resolved = fs::read_link(&proc_link).unwrap_or_default();
                let is_exec = (meta.mask & libc::FAN_OPEN_EXEC_PERM) != 0;
                let decision = evaluate_kernel_event(
                    meta.pid as u32,
                    &resolved,
                    is_exec,
                    &scanner,
                    &mut ransom_detector,
                );
                events_handled += 1;

                if is_exec {
                    let resp_code = match decision {
                        KernelDecision::DenyPreExec { .. } => libc::FAN_DENY,
                        _ => libc::FAN_ALLOW,
                    };
                    let resp = libc::fanotify_response {
                        fd: meta.fd,
                        response: resp_code,
                    };
                    unsafe {
                        let _ = libc::write(
                            fd,
                            &resp as *const _ as *const libc::c_void,
                            std::mem::size_of::<libc::fanotify_response>(),
                        );
                    }
                } else if let KernelDecision::FreezePid { pid, .. } = decision {
                    let _ = freeze_process(pid);
                }

                unsafe { libc::close(meta.fd) };
            }
            offset += meta.event_len as usize;
        }
    }

    unsafe { libc::close(fd) };
    Ok(events_handled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use usn_sbk::eicar_test_payload;

    #[test]
    fn kernel_event_denies_malicious_pre_exec_and_freezes_exact_ransomware_pid() {
        let dir = std::env::temp_dir().join(format!("usn_fanotify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let scanner = SbkScanner::new();
        let mut rdet = RansomwareDetector::new(Duration::from_secs(5), 3, 7.3);

        // 1. Pre-exec block (`FAN_DENY`) on malicious binary/EICAR
        let evil = dir.join("malware_drop.bin");
        fs::write(&evil, eicar_test_payload()).unwrap();
        let exec_dec = evaluate_kernel_event(4242, &evil, true, &scanner, &mut rdet);
        assert!(matches!(exec_dec, KernelDecision::DenyPreExec { .. }));

        // 2. Exact-PID freeze on HWN canary write
        let canary = dir.join("000_DO_NOT_TOUCH_USN_CANARY.txt");
        fs::write(&canary, b"encrypted").unwrap();
        let canary_dec = evaluate_kernel_event(7777, &canary, false, &scanner, &mut rdet);
        assert!(matches!(canary_dec, KernelDecision::FreezePid { pid: 7777, .. }));

        // 3. Exact-PID freeze on high-entropy ransomware write burst (PID 8888)
        let high_ent: Vec<u8> = (0..4096).map(|i| ((i * 197 + 13) % 256) as u8).collect();
        let mut froze_pid = None;
        for i in 0..3 {
            let f = dir.join(format!("victim_{i}.docx.enc"));
            fs::write(&f, &high_ent).unwrap();
            if let KernelDecision::FreezePid { pid, .. } =
                evaluate_kernel_event(8888, &f, false, &scanner, &mut rdet)
            {
                froze_pid = Some(pid);
            }
        }
        assert_eq!(froze_pid, Some(8888));

        let _ = fs::remove_dir_all(&dir);
    }
}
