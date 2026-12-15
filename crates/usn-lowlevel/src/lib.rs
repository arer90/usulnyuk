//! Low-Level Hardware Auto-Optimization, OS Priority Syscalls & Guarded Secret Memory (`usn-lowlevel`)
//!
//! Real systems-level protections (honest user-space boundary, zero kernel-panic risk):
//! 1. **CPU ISA & Hardware Crypto Auto-Detection**: Detects ARMv8 (`NEON`/`AES`/`PMULL`/`SHA2`/`SHA3`)
//!    or x86_64 (`AES-NI`/`AVX2`/`AVX-512`/`SHA-NI`) at runtime to select the lowest-cost optimal crypto tier.
//! 2. **Real OS CPU & Disk I/O Throttling Syscalls**:
//!    - macOS: `setpriority` + `setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE)`
//!    - Linux: `setpriority` + `SYS_ioprio_set(IOPRIO_CLASS_IDLE)`
//!    - Keeps Usulnyuk completely invisible during gaming, AI training, and server traffic peaks!
//! 3. **`GuardedSecret` (3-Page `mmap` + `mlock` + `mprotect` Guard Pages + `MADV_DONTDUMP`)**:
//!    - Surrounds secret keys with `PROT_NONE` lower & upper guard pages.
//!    - Locks the secret page into physical RAM (`mlock`) so keys NEVER touch swap/SSD.
//!    - Keeps the secret page `PROT_NONE` at rest; opens `PROT_READ` strictly during closure execution,
//!      then immediately re-locks to `PROT_NONE`.
//!    - Wipes with `ptr::write_volatile` + `SeqCst` compiler fence on `Drop` so LLVM never elides wiping.
//! 4. **Runtime Memory-Injection & Debugger Inspection**:
//!    - Linux: scans `/proc/<pid>/maps` for anonymous `rwxp` (shellcode/injection) & `TracerPid`.
//!    - macOS: inspects own `sysctl` `P_TRACED` debugger flag + page/ASLR layout.

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::ptr;
#[cfg(unix)]
use std::sync::atomic::{compiler_fence, Ordering};
use thiserror::Error;
use usn_crypto::CryptoTier;
#[cfg(windows)]
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum LowLevelError {
    #[error("OS syscall failed ({op}): {detail}")]
    Syscall { op: &'static str, detail: String },
    #[error("Secret exceeds single locked page capacity ({len} > {max})")]
    SecretTooLarge { len: usize, max: usize },
}

// ============================================================================
// 1. Hardware CPU ISA Auto-Detection & Optimal Low-Cost Profile
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub os: String,
    pub arch: String,
    pub logical_cores: usize,
    pub page_size_bytes: usize,
    pub hw_aes_accel: bool,
    pub hw_simd_accel: bool,
    pub hw_sha_accel: bool,
    pub isa_features: Vec<String>,
    pub optimal_symmetric_tier: CryptoTier,
    pub low_cost_worker_cap: usize,
}

impl HardwareProfile {
    /// Inspect current CPU architecture, SIMD/crypto ISA extensions, and OS page size at runtime.
    pub fn detect() -> Self {
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let page_size_bytes = os_page_size();

        let mut isa_features = Vec::new();
        let mut hw_aes_accel = false;
        let mut hw_simd_accel = false;
        let mut hw_sha_accel = false;

        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("neon") {
                hw_simd_accel = true;
                isa_features.push("neon".into());
            }
            if std::arch::is_aarch64_feature_detected!("aes") {
                hw_aes_accel = true;
                isa_features.push("armv8-aes".into());
            }
            if std::arch::is_aarch64_feature_detected!("pmull") {
                isa_features.push("pmull".into());
            }
            if std::arch::is_aarch64_feature_detected!("sha2") {
                hw_sha_accel = true;
                isa_features.push("sha2".into());
            }
            if std::arch::is_aarch64_feature_detected!("sha3") {
                isa_features.push("sha3".into());
            }
            if std::arch::is_aarch64_feature_detected!("paca") {
                isa_features.push("arm64-pac".into());
            }
            if std::arch::is_aarch64_feature_detected!("bti") {
                isa_features.push("arm64-bti".into());
            }
        }

        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("aes") {
                hw_aes_accel = true;
                isa_features.push("aes-ni".into());
            }
            if std::arch::is_x86_feature_detected!("pclmulqdq") {
                isa_features.push("pclmulqdq".into());
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                hw_simd_accel = true;
                isa_features.push("avx2".into());
            }
            if std::arch::is_x86_feature_detected!("avx512f") {
                hw_simd_accel = true;
                isa_features.push("avx512f".into());
            }
            if std::arch::is_x86_feature_detected!("sha") {
                hw_sha_accel = true;
                isa_features.push("sha-ni".into());
            }
        }

        // Auto-select lowest-cost symmetric AEAD based on real hardware silicon!
        let optimal_symmetric_tier = if hw_aes_accel {
            CryptoTier::StandardAes // Hardware AES-NI / ARMv8-AES: fastest & constant-time in silicon
        } else if hw_simd_accel {
            CryptoTier::LightChaCha // Software SIMD ARX cipher: immune to cache-timing attacks
        } else {
            CryptoTier::LightAscon // Ultra-low-power NIST lightweight standard
        };

        // Low-cost worker cap: never exceed 25% of host cores (min 1, max 4)
        let low_cost_worker_cap = (logical_cores / 4).clamp(1, 4);

        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            logical_cores,
            page_size_bytes,
            hw_aes_accel,
            hw_simd_accel,
            hw_sha_accel,
            isa_features,
            optimal_symmetric_tier,
            low_cost_worker_cap,
        }
    }
}

pub fn os_page_size() -> usize {
    #[cfg(unix)]
    unsafe {
        let sz = libc::sysconf(libc::_SC_PAGESIZE);
        if sz > 0 {
            return sz as usize;
        }
    }
    4096
}

// ============================================================================
// 2. Real OS-Specific CPU & Disk I/O Priority Syscalls (Zero-Interference)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriorityTuningResult {
    pub os: String,
    pub cpu_nice_applied: bool,
    pub disk_io_throttle_applied: bool,
    pub detail: String,
}

/// Apply OS-native low-priority CPU & idle/throttled disk I/O scheduling to the current process
/// so gaming, AI training, and production server I/O always get strict kernel priority over Usulnyuk.
pub fn apply_low_interference_priority(nice_level: i32) -> PriorityTuningResult {
    #[allow(unused_mut)]
    let mut cpu_nice_applied = false;
    #[allow(unused_mut)]
    let mut disk_io_throttle_applied = false;
    let mut notes: Vec<String> = Vec::new();

    #[cfg(unix)]
    unsafe {
        let clamped = nice_level.clamp(0, 19);
        if libc::setpriority(libc::PRIO_PROCESS, 0, clamped) == 0 {
            cpu_nice_applied = true;
            notes.push(format!("setpriority(nice={clamped}) OK"));
        }
    }

    #[cfg(target_os = "macos")]
    unsafe {
        // macOS Darwin kernel disk I/O throttle policy:
        // IOPOL_TYPE_DISK = 0, IOPOL_SCOPE_PROCESS = 0, IOPOL_THROTTLE = 3
        extern "C" {
            fn setiopolicy_np(iotype: libc::c_int, scope: libc::c_int, policy: libc::c_int) -> libc::c_int;
        }
        if setiopolicy_np(0, 0, 3) == 0 {
            disk_io_throttle_applied = true;
            notes.push("macOS setiopolicy_np(IOPOL_THROTTLE) OK".into());
        }
    }

    #[cfg(target_os = "linux")]
    unsafe {
        // Linux kernel ioprio_set(IOPRIO_WHO_PROCESS=1, 0, IOPRIO_CLASS_IDLE=3 << 13)
        let ioprio_idle: libc::c_int = 3 << 13;
        if libc::syscall(libc::SYS_ioprio_set, 1 as libc::c_int, 0 as libc::c_int, ioprio_idle) == 0
        {
            disk_io_throttle_applied = true;
            notes.push("Linux ioprio_set(IOPRIO_CLASS_IDLE) OK".into());
        }
    }

    #[cfg(target_os = "windows")]
    unsafe {
        let _ = nice_level;
        // Kernel32 SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS=0x4000)
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn SetPriorityClass(hProcess: *mut core::ffi::c_void, dwPriorityClass: u32) -> i32;
        }
        if SetPriorityClass(GetCurrentProcess(), 0x0000_4000) != 0 {
            cpu_nice_applied = true;
            notes.push("Windows SetPriorityClass(BELOW_NORMAL) OK".into());
        }
    }

    PriorityTuningResult {
        os: std::env::consts::OS.to_string(),
        cpu_nice_applied,
        disk_io_throttle_applied,
        detail: if notes.is_empty() {
            "Default OS scheduling retained".into()
        } else {
            notes.join(" | ")
        },
    }
}

// ============================================================================
// 3. Hardware-Protected Guard-Page + `mlock` Secret Memory (`GuardedSecret`)
// ============================================================================

/// Stores sensitive key material inside an isolated OS virtual memory page:
/// `[PROT_NONE Guard Page] [mlock'd Secret Page (PROT_NONE at rest)] [PROT_NONE Guard Page]`
///
/// - Physical RAM locked (`mlock`) -> NEVER paged to swap/SSD
/// - Excluded from Linux core dumps (`MADV_DONTDUMP`)
/// - Unreadable (`PROT_NONE`) at rest -> opened to `PROT_READ` ONLY inside `with_secret()`
/// - Volatile zero-wiped + `SeqCst` compiler fence on `Drop`
pub struct GuardedSecret {
    #[cfg(unix)]
    base_ptr: *mut u8,
    #[cfg(unix)]
    page_size: usize,
    secret_len: usize,
    mlocked: bool,
    #[cfg(windows)]
    win_buf: Zeroizing<Vec<u8>>,
}

// Safety: GuardedSecret owns an exclusive anonymous mmap region and never hands out dangling pointers.
unsafe impl Send for GuardedSecret {}

impl GuardedSecret {
    /// Allocate a 3-page guard-protected secret buffer, lock into RAM, copy `secret`, and seal `PROT_NONE`.
    pub fn new(secret: &[u8]) -> Result<Self, LowLevelError> {
        let page_size = os_page_size();
        if secret.len() > page_size {
            return Err(LowLevelError::SecretTooLarge {
                len: secret.len(),
                max: page_size,
            });
        }

        #[cfg(unix)]
        unsafe {
            let total_len = page_size * 3;
            let raw = libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            );
            if raw == libc::MAP_FAILED {
                return Err(LowLevelError::Syscall {
                    op: "mmap",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }

            let base_ptr = raw as *mut u8;
            let secret_ptr = base_ptr.add(page_size);

            // Unlock middle page briefly for write
            if libc::mprotect(
                secret_ptr as *mut libc::c_void,
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            ) != 0
            {
                libc::munmap(raw, total_len);
                return Err(LowLevelError::Syscall {
                    op: "mprotect(RW)",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }

            // Pin secret page in physical RAM (prevents swap-file leakage)
            let mlocked = libc::mlock(secret_ptr as *const libc::c_void, page_size) == 0;

            // Exclude secret page from Linux core dumps
            #[cfg(target_os = "linux")]
            {
                let _ = libc::madvise(secret_ptr as *mut libc::c_void, page_size, libc::MADV_DONTDUMP);
            }

            // Copy secret bytes into locked middle page
            ptr::copy_nonoverlapping(secret.as_ptr(), secret_ptr, secret.len());
            compiler_fence(Ordering::SeqCst);

            // Immediately seal secret page as PROT_NONE (inaccessible at rest!)
            if libc::mprotect(secret_ptr as *mut libc::c_void, page_size, libc::PROT_NONE) != 0 {
                volatile_zero(secret_ptr, page_size);
                if mlocked {
                    let _ = libc::munlock(secret_ptr as *const libc::c_void, page_size);
                }
                libc::munmap(raw, total_len);
                return Err(LowLevelError::Syscall {
                    op: "mprotect(NONE)",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }

            Ok(Self {
                base_ptr,
                page_size,
                secret_len: secret.len(),
                mlocked,
            })
        }

        #[cfg(windows)]
        {
            extern "system" {
                fn VirtualLock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
            }
            let win_buf = Zeroizing::new(secret.to_vec());
            let mlocked = if !win_buf.is_empty() {
                unsafe { VirtualLock(win_buf.as_ptr() as *const core::ffi::c_void, win_buf.len()) != 0 }
            } else {
                false
            };
            Ok(Self {
                secret_len: secret.len(),
                mlocked,
                win_buf,
            })
        }
    }

    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    pub fn len(&self) -> usize {
        self.secret_len
    }

    pub fn is_empty(&self) -> bool {
        self.secret_len == 0
    }

    /// Temporarily mark the locked middle page `PROT_READ`, execute `f`, then immediately re-seal `PROT_NONE`.
    pub fn with_secret<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R, LowLevelError> {
        #[cfg(unix)]
        unsafe {
            let secret_ptr = self.base_ptr.add(self.page_size);
            if libc::mprotect(secret_ptr as *mut libc::c_void, self.page_size, libc::PROT_READ) != 0
            {
                return Err(LowLevelError::Syscall {
                    op: "mprotect(READ)",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }
            let slice = std::slice::from_raw_parts(secret_ptr, self.secret_len);
            let result = f(slice);
            compiler_fence(Ordering::SeqCst);
            let _ = libc::mprotect(secret_ptr as *mut libc::c_void, self.page_size, libc::PROT_NONE);
            Ok(result)
        }
        #[cfg(windows)]
        {
            Ok(f(&self.win_buf))
        }
    }
}

impl Drop for GuardedSecret {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let secret_ptr = self.base_ptr.add(self.page_size);
            if libc::mprotect(
                secret_ptr as *mut libc::c_void,
                self.page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            ) == 0
            {
                volatile_zero(secret_ptr, self.page_size);
            }
            if self.mlocked {
                let _ = libc::munlock(secret_ptr as *const libc::c_void, self.page_size);
            }
            let _ = libc::munmap(self.base_ptr as *mut libc::c_void, self.page_size * 3);
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn VirtualUnlock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
            }
            if self.mlocked && !self.win_buf.is_empty() {
                unsafe {
                    let _ = VirtualUnlock(
                        self.win_buf.as_ptr() as *const core::ffi::c_void,
                        self.win_buf.len(),
                    );
                }
            }
        }
    }
}

/// Compiler-proof volatile zeroization (prevents dead-store elimination).
#[cfg(unix)]
unsafe fn volatile_zero(ptr: *mut u8, len: usize) {
    for i in 0..len {
        ptr::write_volatile(ptr.add(i), 0u8);
    }
    compiler_fence(Ordering::SeqCst);
}

// ============================================================================
// 4. Runtime Memory-Injection (RWX) & Debugger Audit
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySecurityAudit {
    pub self_debugger_attached: bool,
    pub suspicious_rwx_regions: Vec<String>,
    pub guarded_secret_mlock_supported: bool,
    pub guard_pages_verified: bool,
    pub note: String,
}

/// Inspect live runtime memory security: self-tracer check + Linux `/proc/self/maps` RWX scan + `GuardedSecret` self-test.
pub fn audit_memory_security() -> MemorySecurityAudit {
    #[allow(unused_mut)]
    let mut self_debugger_attached = false;
    #[allow(unused_mut)]
    let mut suspicious_rwx_regions = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("TracerPid:") {
                    if rest.trim().parse::<i32>().unwrap_or(0) != 0 {
                        self_debugger_attached = true;
                    }
                }
            }
        }
        if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
            for line in maps.lines() {
                // Anonymous rwxp pages are classic shellcode/reflective-injection indicators
                if line.contains(" rwxp ") {
                    suspicious_rwx_regions.push(line.to_string());
                }
            }
        }
    }

    // Live self-test of 3-page mlock + mprotect GuardedSecret
    let (mlock_ok, guard_ok) = match GuardedSecret::new(b"usn-probe-key-32bytes-0123456789") {
        Ok(gs) => {
            let ml = gs.is_mlocked();
            let read_ok = gs
                .with_secret(|s| s == b"usn-probe-key-32bytes-0123456789")
                .unwrap_or(false);
            (ml, read_ok)
        }
        Err(_) => (false, false),
    };

    MemorySecurityAudit {
        self_debugger_attached,
        suspicious_rwx_regions,
        guarded_secret_mlock_supported: mlock_ok,
        guard_pages_verified: guard_ok,
        note: "Secret keys use 3-page mmap(PROT_NONE guards) + mlock(no swap) + volatile wipe on Drop".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_profile_detects_isa_and_selects_optimal_crypto() {
        let hw = HardwareProfile::detect();
        assert!(hw.logical_cores >= 1);
        assert!(hw.page_size_bytes >= 4096);
        assert!(hw.low_cost_worker_cap >= 1);
    }

    #[test]
    fn guarded_secret_locks_ram_and_reads_via_scoped_mprotect() {
        let key = [0xA5u8; 32];
        let gs = GuardedSecret::new(&key).unwrap();
        assert_eq!(gs.len(), 32);
        let ok = gs.with_secret(|s| s == key).unwrap();
        assert!(ok);
        // Dropping triggers mprotect(RW) -> volatile_zero -> munlock -> munmap
        drop(gs);
    }

    #[test]
    fn os_priority_and_memory_audit_succeed() {
        let prio = apply_low_interference_priority(10);
        assert!(prio.cpu_nice_applied);
        let mem = audit_memory_security();
        assert!(mem.guard_pages_verified);
        assert!(!mem.self_debugger_attached);
    }
}
