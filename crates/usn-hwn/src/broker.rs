//! HWN Real-Time Original Value Masking Broker (`SO_PEERCRED` / `LOCAL_PEERPID` Unix Domain Socket)
//!
//! Solves the runtime gap between `CloakedVault` and live server apps/AI agents:
//! - Listens on a local Unix Domain Socket (e.g., `/run/usulnyuk/hwn.sock`).
//! - Uses **OS kernel peer credential syscalls** (unforgeable by userland processes!):
//!   - Linux: `getsockopt(fd, SOL_SOCKET, SO_PEERCRED)` -> `(pid, uid, gid)`
//!   - macOS: `getpeereid` + `getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID)` -> `(pid, uid, gid)`
//! - If peer UID/PID is in the trusted allowlist -> serves the real decrypted secret.
//! - If peer is untrusted or a hijacked AI agent -> conceals original, serves the **watermarked decoy husk**,
//!   and emits an immediate `HWN_BROKER_DECEPTION` alert!

#[cfg(unix)]
use crate::{CloakAccessResult, CloakedVault, HwnError};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelPeerIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl KernelPeerIdentity {
    pub fn caller_tag(&self) -> String {
        format!("uid:{}:pid:{}", self.uid, self.pid)
    }

    pub fn uid_tag(&self) -> String {
        format!("uid:{}", self.uid)
    }
}

/// Extract unforgeable kernel-verified peer `(pid, uid, gid)` from a connected Unix domain socket.
#[cfg(unix)]
pub fn query_kernel_peer_identity(stream: &UnixStream) -> Result<KernelPeerIdentity, HwnError> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();

    #[cfg(target_os = "linux")]
    unsafe {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if rc != 0 {
            return Err(HwnError::Io(std::io::Error::last_os_error()));
        }
        Ok(KernelPeerIdentity {
            pid: cred.pid as u32,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    #[cfg(target_os = "macos")]
    unsafe {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if libc::getpeereid(fd, &mut uid, &mut gid) != 0 {
            return Err(HwnError::Io(std::io::Error::last_os_error()));
        }
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SOL_LOCAL = 0, LOCAL_PEERPID = 0x002 on Darwin XNU
        let _ = libc::getsockopt(
            fd,
            0,
            0x002,
            &mut pid as *mut _ as *mut libc::c_void,
            &mut len,
        );
        Ok(KernelPeerIdentity {
            pid: pid.max(0) as u32,
            uid,
            gid,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        Ok(KernelPeerIdentity {
            pid: 0,
            uid: 65534,
            gid: 65534,
        })
    }
}

/// Handle a single secret request over a Unix socket using kernel-verified peer credentials.
#[cfg(unix)]
pub fn handle_broker_client(
    mut stream: UnixStream,
    vault: &CloakedVault,
) -> Result<CloakAccessResult, HwnError> {
    let peer = query_kernel_peer_identity(&stream)?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let key_name = line.trim();

    // Match either exact `uid:<uid>:pid:<pid>` OR trusted `uid:<uid>` policy
    let res = match vault.read_for_caller(key_name, &peer.caller_tag()) {
        Ok(r) if r.served_real_original => r,
        _ => vault.read_for_caller(key_name, &peer.uid_tag())?,
    };

    let json = serde_json::to_string(&res)?;
    writeln!(stream, "{json}")?;
    stream.flush()?;
    Ok(res)
}

/// Bind and serve `max_requests` (or forever if `None`) on a Unix domain socket.
#[cfg(unix)]
pub fn serve_unix_broker(
    socket_path: &Path,
    vault: &CloakedVault,
    max_requests: Option<usize>,
) -> Result<usize, HwnError> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    let mut handled = 0usize;
    for stream in listener.incoming().flatten() {
        let _ = handle_broker_client(stream, vault);
        handled += 1;
        if let Some(lim) = max_requests {
            if handled >= lim {
                break;
            }
        }
    }
    Ok(handled)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use usn_crypto::CryptoTier;

    #[test]
    fn unix_socket_broker_uses_kernel_peer_creds_to_cloak_untrusted_callers() {
        let dir = std::env::temp_dir().join(format!("usn_broker_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("hwn_broker.sock");

        let my_uid = unsafe { libc::getuid() };

        // 1. Broker trusting our UID -> kernel peer creds prove UID matches -> serves REAL original!
        let mut trusted_vault = CloakedVault::new(
            [0x22u8; 32],
            CryptoTier::LightAscon,
            vec![format!("uid:{my_uid}")],
        );
        trusted_vault
            .store_cloaked("DB_KEY", "REAL-SECRET-VAL", "HWN-DECOY-VAL")
            .unwrap();

        let sock1 = sock.clone();
        let srv1 = std::thread::spawn(move || serve_unix_broker(&sock1, &trusted_vault, Some(1)));
        std::thread::sleep(std::time::Duration::from_millis(60));
        let mut c1 = UnixStream::connect(&sock).unwrap();
        writeln!(c1, "DB_KEY").unwrap();
        let mut resp1 = String::new();
        BufReader::new(c1).read_line(&mut resp1).unwrap();
        let r1: CloakAccessResult = serde_json::from_str(&resp1).unwrap();
        assert!(r1.served_real_original);
        assert_eq!(r1.value, "REAL-SECRET-VAL");
        srv1.join().unwrap().unwrap();

        // 2. Broker trusting ONLY uid:0 (not our UID) -> kernel proves caller untrusted -> serves DECOY + alert!
        let mut locked_vault = CloakedVault::new(
            [0x22u8; 32],
            CryptoTier::LightAscon,
            vec!["uid:999999".into()],
        );
        locked_vault
            .store_cloaked("DB_KEY", "REAL-SECRET-VAL", "HWN-DECOY-VAL")
            .unwrap();

        let sock2 = sock.clone();
        let srv2 = std::thread::spawn(move || serve_unix_broker(&sock2, &locked_vault, Some(1)));
        std::thread::sleep(std::time::Duration::from_millis(60));
        let mut c2 = UnixStream::connect(&sock).unwrap();
        writeln!(c2, "DB_KEY").unwrap();
        let mut resp2 = String::new();
        BufReader::new(c2).read_line(&mut resp2).unwrap();
        let r2: CloakAccessResult = serde_json::from_str(&resp2).unwrap();
        assert!(!r2.served_real_original);
        assert_eq!(r2.value, "HWN-DECOY-VAL");
        assert!(r2.deception_alert.is_some());
        srv2.join().unwrap().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
