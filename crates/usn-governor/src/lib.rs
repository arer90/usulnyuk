//! Zero-Interference Workload Governor (`usn-governor`)
//!
//! Ensures Usulnyuk never causes frame drops during gaming, never stalls AI/ML training,
//! and never saturates production servers — while keeping lightweight real-time guards alive.

use serde::{Deserialize, Serialize};
use std::path::Path;
use sysinfo::{ProcessesToUpdate, System};
use usn_crypto::CryptoTier;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadMode {
    /// System is calm — full AV scan, bad-sector scrub, and CVE indexing permitted.
    Idle,
    /// Normal desktop/server operation — moderate concurrency.
    Normal,
    /// Active game detected — zero heavy scans, 1-thread ultra-low-latency guard only.
    GameMode,
    /// Active AI/ML training or inference detected — defer heavy I/O, whitelist checkpoint writes.
    AiTrainingMode,
    /// Server CPU/RAM peak — throttle background tasks immediately.
    ServerPeakMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionBudget {
    pub mode: WorkloadMode,
    pub cpu_usage_percent: f32,
    pub memory_usage_percent: f32,
    pub detected_workloads: Vec<String>,
    pub allow_heavy_av_scan: bool,
    pub allow_bad_sector_scrub: bool,
    pub keep_realtime_canary_guard: bool,
    pub max_worker_threads: usize,
    pub io_yield_ms: u64,
    pub recommended_crypto_tier: CryptoTier,
}

const GAME_SIGNATURES: &[&str] = &[
    "steam",
    "unrealengine",
    "unityplayer",
    "wine64-preloader",
    "proton",
    "gamemoded",
    "leagueclient",
    "valorant",
    "overwatch",
    "cyberpunk",
    "eldenring",
    "minecraft",
    "genshin",
    "cs2",
    "dota2",
];

const AI_TRAINING_SIGNATURES: &[&str] = &[
    "torchrun",
    "deepspeed",
    "accelerate",
    "vllm",
    "ollama",
    "llama-server",
    "llama-cli",
    "mlx_lm",
    "tritonserver",
    "ray::",
    "tensorboard",
    "ComfyUI",
];

const AI_CMDLINE_HINTS: &[&str] = &[
    "torch",
    "train.py",
    "finetune",
    "deepspeed",
    "transformers",
    "jax",
    "tensorflow",
    "mlx",
    "diffusers",
    "vllm",
];

const TRUSTED_ML_GAME_EXTENSIONS: &[&str] = &[
    "safetensors",
    "ckpt",
    "gguf",
    "onnx",
    "tfevents",
    "pak",
    "vpk",
    "shader",
    "dxvk-cache",
    "foz",
];

pub struct WorkloadGovernor {
    /// `None` when the OS process/CPU view cannot be opened (sysinfo 0.40+ `System::new` is fallible).
    sys: Option<System>,
}

impl Default for WorkloadGovernor {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkloadGovernor {
    pub fn new() -> Self {
        let sys = System::new().ok().map(|mut sys| {
            sys.refresh_cpu_usage();
            sys
        });
        Self { sys }
    }

    /// Inspect live system state and return a Zero-Interference execution budget.
    pub fn assess(&mut self) -> ExecutionBudget {
        let Some(sys) = self.sys.as_mut() else {
            // No system view: assume a fully loaded host so background work stays throttled.
            return Self::budget_from_signals(100.0, 100.0, Vec::new(), Vec::new());
        };
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        sys.refresh_processes(ProcessesToUpdate::All, true);

        let cpu_usage = sys.global_cpu_usage();
        let total_mem = sys.total_memory().max(1) as f32;
        let used_mem = sys.used_memory() as f32;
        let mem_pct = (used_mem / total_mem) * 100.0;

        let mut detected_games = Vec::new();
        let mut detected_ai = Vec::new();

        for proc_ in sys.processes().values() {
            let name = proc_.name().to_string_lossy().to_lowercase();
            let cmd_joined = proc_
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().to_lowercase())
                .collect::<Vec<_>>()
                .join(" ");

            if GAME_SIGNATURES.iter().any(|g| name.contains(g)) {
                detected_games.push(proc_.name().to_string_lossy().to_string());
            }

            let is_ai_name = AI_TRAINING_SIGNATURES
                .iter()
                .any(|a| name.contains(&a.to_lowercase()));
            let is_ai_py = (name.contains("python") || name.contains("uv"))
                && AI_CMDLINE_HINTS.iter().any(|h| cmd_joined.contains(h));

            if is_ai_name || is_ai_py {
                detected_ai.push(proc_.name().to_string_lossy().to_string());
            }
        }

        detected_games.sort();
        detected_games.dedup();
        detected_ai.sort();
        detected_ai.dedup();

        Self::budget_from_signals(cpu_usage, mem_pct, detected_games, detected_ai)
    }

    /// Deterministic policy builder (also directly testable without real game/GPU processes).
    pub fn budget_from_signals(
        cpu_usage_percent: f32,
        memory_usage_percent: f32,
        detected_games: Vec<String>,
        detected_ai: Vec<String>,
    ) -> ExecutionBudget {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);

        if !detected_games.is_empty() {
            return ExecutionBudget {
                mode: WorkloadMode::GameMode,
                cpu_usage_percent,
                memory_usage_percent,
                detected_workloads: detected_games,
                allow_heavy_av_scan: false,
                allow_bad_sector_scrub: false,
                keep_realtime_canary_guard: true,
                max_worker_threads: 1,
                io_yield_ms: 50,
                recommended_crypto_tier: CryptoTier::LightAscon,
            };
        }

        if !detected_ai.is_empty() {
            return ExecutionBudget {
                mode: WorkloadMode::AiTrainingMode,
                cpu_usage_percent,
                memory_usage_percent,
                detected_workloads: detected_ai,
                allow_heavy_av_scan: false,
                allow_bad_sector_scrub: false,
                keep_realtime_canary_guard: true,
                max_worker_threads: 1,
                io_yield_ms: 40,
                recommended_crypto_tier: CryptoTier::LightChaCha,
            };
        }

        if cpu_usage_percent >= 70.0 || memory_usage_percent >= 85.0 {
            return ExecutionBudget {
                mode: WorkloadMode::ServerPeakMode,
                cpu_usage_percent,
                memory_usage_percent,
                detected_workloads: vec![format!(
                    "high-load(cpu={:.1}%,mem={:.1}%)",
                    cpu_usage_percent, memory_usage_percent
                )],
                allow_heavy_av_scan: false,
                allow_bad_sector_scrub: false,
                keep_realtime_canary_guard: true,
                max_worker_threads: 1,
                io_yield_ms: 30,
                recommended_crypto_tier: CryptoTier::LightChaCha,
            };
        }

        if cpu_usage_percent < 25.0 && memory_usage_percent < 65.0 {
            return ExecutionBudget {
                mode: WorkloadMode::Idle,
                cpu_usage_percent,
                memory_usage_percent,
                detected_workloads: vec![],
                allow_heavy_av_scan: true,
                allow_bad_sector_scrub: true,
                keep_realtime_canary_guard: true,
                max_worker_threads: (cores / 2).clamp(1, 4),
                io_yield_ms: 0,
                recommended_crypto_tier: CryptoTier::PostQuantumHybrid,
            };
        }

        ExecutionBudget {
            mode: WorkloadMode::Normal,
            cpu_usage_percent,
            memory_usage_percent,
            detected_workloads: vec![],
            allow_heavy_av_scan: true,
            allow_bad_sector_scrub: false,
            keep_realtime_canary_guard: true,
            max_worker_threads: (cores / 4).clamp(1, 2),
            io_yield_ms: 10,
            recommended_crypto_tier: CryptoTier::StandardAes,
        }
    }

    /// Returns true if a file extension belongs to high-entropy ML checkpoints or game asset caches.
    /// SECURITY: Always prefer `is_verified_high_entropy_artifact(path, bytes)` to defeat ransomware
    /// that spoofs `.safetensors` or `.gguf` extensions on encrypted victim files!
    pub fn is_trusted_high_entropy_artifact(path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|ext| {
                let lower = ext.to_lowercase();
                TRUSTED_ML_GAME_EXTENSIONS.iter().any(|t| *t == lower)
            })
            .unwrap_or(false)
    }

    /// Strict anti-spoofing validator: verifies BOTH the ML/game extension AND its binary magic/header framing!
    /// Pure ransomware ciphertext renamed to `invoice.pdf.safetensors` FAILS this check and gets frozen.
    pub fn is_verified_high_entropy_artifact(path: &Path, content: &[u8]) -> bool {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        match ext.to_lowercase().as_str() {
            "safetensors" => {
                // Safetensors spec: [8-byte LE u64 header_len][JSON header `{...}`][tensor bytes]
                if content.len() < 10 {
                    return false;
                }
                let hdr_len = u64::from_le_bytes(content[0..8].try_into().unwrap()) as usize;
                if !(2..=10_000_000).contains(&hdr_len) || 8 + hdr_len > content.len() {
                    return false;
                }
                let hdr = &content[8..8 + hdr_len];
                hdr.first() == Some(&b'{') && hdr.iter().rev().find(|b| !b.is_ascii_whitespace()) == Some(&b'}')
            }
            "gguf" => content.starts_with(b"GGUF"),
            "vpk" => content.starts_with(&[0x34, 0x12, 0xAA, 0x55]),
            "pak" => content.starts_with(b"PACK") || content.starts_with(b"PK\x03\x04"),
            "onnx" => content.len() >= 4 && matches!(content[0], 0x08 | 0x12),
            "tfevents" | "shader" | "dxvk-cache" | "foz" | "ckpt" => {
                // Require non-empty structured prefix (not pure random ciphertext starting with random bytes)
                content.starts_with(b"PK\x03\x04") || content.starts_with(b"\x80") || content.len() >= 16 && content[0..4] == [0, 0, 0, 0]
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_and_ai_modes_defer_heavy_io_and_keep_guard() {
        let g = WorkloadGovernor::budget_from_signals(40.0, 50.0, vec!["steam".into()], vec![]);
        assert_eq!(g.mode, WorkloadMode::GameMode);
        assert!(!g.allow_heavy_av_scan);
        assert!(!g.allow_bad_sector_scrub);
        assert!(g.keep_realtime_canary_guard);
        assert_eq!(g.max_worker_threads, 1);

        let ai = WorkloadGovernor::budget_from_signals(80.0, 75.0, vec![], vec!["torchrun".into()]);
        assert_eq!(ai.mode, WorkloadMode::AiTrainingMode);
        assert!(!ai.allow_heavy_av_scan);
        assert!(ai.keep_realtime_canary_guard);

        let idle = WorkloadGovernor::budget_from_signals(10.0, 30.0, vec![], vec![]);
        assert_eq!(idle.mode, WorkloadMode::Idle);
        assert!(idle.allow_heavy_av_scan);
        assert!(idle.allow_bad_sector_scrub);
        assert_eq!(idle.recommended_crypto_tier, CryptoTier::PostQuantumHybrid);
    }

    #[test]
    fn recognizes_real_ml_checkpoints_and_blocks_spoofed_ransomware_extensions() {
        // Real safetensors binary framing: 8-byte LE len + `{"__metadata__":{}}` + high-entropy tensor data
        let hdr = br#"{"__metadata__":{"format":"pt"}}"#;
        let mut real_st = (hdr.len() as u64).to_le_bytes().to_vec();
        real_st.extend_from_slice(hdr);
        real_st.extend_from_slice(&[0xABu8; 256]);
        assert!(WorkloadGovernor::is_verified_high_entropy_artifact(
            Path::new("model-00001.safetensors"),
            &real_st
        ));

        // Real GGUF magic header
        assert!(WorkloadGovernor::is_verified_high_entropy_artifact(
            Path::new("llama3-q4.gguf"),
            b"GGUF\x03\x00\x00\x00randomweights"
        ));

        // RED-TEAM SPOOF: Ransomware encrypts a PDF with random ciphertext and names it `.safetensors`!
        let spoofed_ciphertext: Vec<u8> = (0..4096).map(|i| ((i * 197 + 13) % 256) as u8).collect();
        assert!(!WorkloadGovernor::is_verified_high_entropy_artifact(
            Path::new("invoice.pdf.safetensors"),
            &spoofed_ciphertext
        ));
    }
}
