//! Zero-Telemetry & Anonymity Engine (`usn-privacy`)
//!
//! Ensures Usulnyuk protects user & server anonymity — never leaking identity, paths,
//! IPs, emails, or tokens to cloud vendors, logs, or external LLM/MCP operators:
//!
//! 1. **Zero-Telemetry Architecture**: 0 vendor beacons, 0 cloud file uploads, 100% local execution.
//! 2. **3-Tier Privacy Modes**:
//!    - `Standard`: Unredacted local output for direct admin debugging.
//!    - `Pseudonymous`: Replaces usernames & IPv4s with per-session ephemeral BLAKE3-salted IDs
//!      (`anon_9f3a1c2b`), enabling incident correlation without revealing true identity.
//!    - `StrictAnonymous`: Completely redacts usernames, home paths, emails, IPs, AWS/API/Bearer tokens,
//!      and JWTs before data exits to logs, webhooks, or cloud AI/MCP clients.
//! 3. **Recursive JSON Scrubber**: Wraps `usn-mcp` responses so external LLMs never see raw PII.

use rand::Rng;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use usn_crypto::blake3_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivacyMode {
    Standard,
    Pseudonymous,
    StrictAnonymous,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymityPosture {
    pub zero_telemetry_enforced: bool,
    pub cloud_sample_uploads: bool,
    pub default_mode: PrivacyMode,
    pub proxy_or_tor_env_detected: Option<String>,
    pub scrubbed_categories: Vec<String>,
    pub network_boundary_note: String,
}

pub struct PrivacyScrubber {
    mode: PrivacyMode,
    session_salt: [u8; 32],
    re_pem_key: Regex,
    re_home_unix: Regex,
    re_home_win: Regex,
    re_ipv4: Regex,
    re_ipv6: Regex,
    re_email: Regex,
    re_secret_tokens: Regex,
}

impl PrivacyScrubber {
    pub fn new(mode: PrivacyMode) -> Self {
        let mut session_salt = [0u8; 32];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut session_salt);
        Self::with_salt(mode, session_salt)
    }

    pub fn with_salt(mode: PrivacyMode, session_salt: [u8; 32]) -> Self {
        Self {
            mode,
            session_salt,
            re_pem_key: Regex::new(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .unwrap(),
            re_home_unix: Regex::new(r"(/(?:Users|home)/)([^/\s'\x22]+)").unwrap(),
            re_home_win: Regex::new(r"(?i)([A-Z]:\\Users\\)([^\\\s'\x22]+)").unwrap(),
            re_ipv4: Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b").unwrap(),
            re_ipv6: Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b").unwrap(),
            re_email: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap(),
            re_secret_tokens: Regex::new(
                r"(?i)(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,}|sk-(?:proj-|live-)?[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|Bearer\s+[A-Za-z0-9._\-]{8,})"
            )
            .unwrap(),
        }
    }

    fn pseudo_tag(&self, prefix: &str, raw: &str) -> String {
        let mut buf = Vec::with_capacity(32 + raw.len());
        buf.extend_from_slice(&self.session_salt);
        buf.extend_from_slice(raw.as_bytes());
        let h = blake3_hex(&buf);
        format!("{prefix}_{}", &h[..8])
    }

    /// Scrub a plain string according to `self.mode`.
    pub fn scrub_str(&self, input: &str) -> String {
        if self.mode == PrivacyMode::Standard {
            return input.to_string();
        }

        // 1. Always redact PEM private keys & credentials/tokens/JWTs in non-standard modes
        let s = self
            .re_pem_key
            .replace_all(input, "[REDACTED_PRIVATE_KEY]")
            .into_owned();
        let s = self
            .re_secret_tokens
            .replace_all(&s, "[REDACTED_TOKEN]")
            .into_owned();

        // 2. Scrub Unix home usernames (`/Users/alice/` -> `/Users/<anon>/` or `/Users/usr_xxxxxxxx/`)
        let s = self
            .re_home_unix
            .replace_all(&s, |caps: &Captures| {
                let prefix = &caps[1];
                let user = &caps[2];
                match self.mode {
                    PrivacyMode::StrictAnonymous => format!("{prefix}<anon>"),
                    PrivacyMode::Pseudonymous => format!("{prefix}{}", self.pseudo_tag("usr", user)),
                    PrivacyMode::Standard => caps[0].to_string(),
                }
            })
            .into_owned();

        // 3. Scrub Windows home usernames
        let s = self
            .re_home_win
            .replace_all(&s, |caps: &Captures| {
                let prefix = &caps[1];
                let user = &caps[2];
                match self.mode {
                    PrivacyMode::StrictAnonymous => format!("{prefix}<anon>"),
                    PrivacyMode::Pseudonymous => format!("{prefix}{}", self.pseudo_tag("usr", user)),
                    PrivacyMode::Standard => caps[0].to_string(),
                }
            })
            .into_owned();

        // 4. Scrub Email addresses
        let s = self
            .re_email
            .replace_all(&s, |caps: &Captures| match self.mode {
                PrivacyMode::StrictAnonymous => "[REDACTED_EMAIL]".to_string(),
                PrivacyMode::Pseudonymous => self.pseudo_tag("mail", &caps[0]),
                PrivacyMode::Standard => caps[0].to_string(),
            })
            .into_owned();

        // 5. Scrub IPv4 & IPv6 addresses (preserve loopback 127.0.0.1 / ::1 for local diagnostics)
        let s = self
            .re_ipv4
            .replace_all(&s, |caps: &Captures| {
                let ip = &caps[0];
                if ip == "127.0.0.1" {
                    return ip.to_string();
                }
                match self.mode {
                    PrivacyMode::StrictAnonymous => "[REDACTED_IP]".to_string(),
                    PrivacyMode::Pseudonymous => self.pseudo_tag("ip", ip),
                    PrivacyMode::Standard => ip.to_string(),
                }
            })
            .into_owned();

        let s = self
            .re_ipv6
            .replace_all(&s, |caps: &Captures| {
                let ip = &caps[0];
                if ip == "::1" || ip.contains("::") && ip.len() < 5 {
                    return ip.to_string();
                }
                match self.mode {
                    PrivacyMode::StrictAnonymous => "[REDACTED_IPV6]".to_string(),
                    PrivacyMode::Pseudonymous => self.pseudo_tag("ip6", ip),
                    PrivacyMode::Standard => ip.to_string(),
                }
            })
            .into_owned();

        s
    }

    /// Recursively scrub all string values inside a JSON payload (used by `usn-mcp` & logs).
    pub fn scrub_json(&self, val: Value) -> Value {
        if self.mode == PrivacyMode::Standard {
            return val;
        }
        match val {
            Value::String(s) => Value::String(self.scrub_str(&s)),
            Value::Array(arr) => Value::Array(arr.into_iter().map(|v| self.scrub_json(v)).collect()),
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, v)| (k, self.scrub_json(v)))
                    .collect(),
            ),
            other => other,
        }
    }
}

/// Report Usulnyuk's active Zero-Telemetry & Anonymity posture.
pub fn audit_anonymity_posture(mode: PrivacyMode) -> AnonymityPosture {
    let proxy = std::env::var("USN_TOR_SOCKS5")
        .or_else(|_| std::env::var("ALL_PROXY"))
        .or_else(|_| std::env::var("HTTPS_PROXY"))
        .ok();

    AnonymityPosture {
        zero_telemetry_enforced: true,
        cloud_sample_uploads: false,
        default_mode: mode,
        proxy_or_tor_env_detected: proxy,
        scrubbed_categories: vec![
            "home_usernames".into(),
            "ipv4_and_ipv6_addresses".into(),
            "email_addresses".into(),
            "pem_private_keys".into(),
            "aws_google_slack_api_github_bearer_jwt_tokens".into(),
        ],
        network_boundary_note: "Zero telemetry & zero cloud uploads by design. For IP-level browsing anonymity, compose Usulnyuk with Tor / WireGuard / SOCKS5 proxy.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_and_pseudonymous_scrubbing_removes_pii_and_tokens() {
        let raw = "Alert at /Users/alice/app/.env from 203.0.113.45 by alice@corp.com token=sk-live-secret1234567890 key=AKIA1234567890ABCDEF";

        let strict = PrivacyScrubber::new(PrivacyMode::StrictAnonymous);
        let s = strict.scrub_str(raw);
        assert!(!s.contains("alice"));
        assert!(!s.contains("203.0.113.45"));
        assert!(!s.contains("sk-live-secret"));
        assert!(!s.contains("AKIA1234567890ABCDEF"));
        assert!(s.contains("/Users/<anon>/app/.env"));
        assert!(s.contains("[REDACTED_IP]"));
        assert!(s.contains("[REDACTED_EMAIL]"));
        assert!(s.contains("[REDACTED_TOKEN]"));

        let pseudo = PrivacyScrubber::new(PrivacyMode::Pseudonymous);
        let p1 = pseudo.scrub_str("from 203.0.113.45 to /Users/alice/a");
        let p2 = pseudo.scrub_str("from 203.0.113.45 to /Users/alice/b");
        assert!(!p1.contains("alice"));
        assert!(!p1.contains("203.0.113.45"));
        // Same session produces consistent pseudonymous correlation IDs
        assert_eq!(
            p1.split_whitespace().nth(1),
            p2.split_whitespace().nth(1)
        );

        // Recursive JSON scrubbing for MCP
        let j = strict.scrub_json(json!({"target": "/home/bob/.ssh/id_rsa", "ip": "198.51.100.7"}));
        assert_eq!(j["target"], "/home/<anon>/.ssh/id_rsa");
        assert_eq!(j["ip"], "[REDACTED_IP]");

        // Red-team: IPv6, PEM private keys, Google API key, and Slack bot token
        let extra = "ipv6=2001:0db8:85a3:0000:0000:8a2e:0370:7334 g=AIzaSyA1234567890abcdefghijk sl=xoxb-1234567890-abcdef -----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----";
        let scrubbed_extra = strict.scrub_str(extra);
        assert!(!scrubbed_extra.contains("2001:0db8"));
        assert!(!scrubbed_extra.contains("AIzaSyA"));
        assert!(!scrubbed_extra.contains("xoxb-"));
        assert!(!scrubbed_extra.contains("SECRET"));
        assert!(scrubbed_extra.contains("[REDACTED_IPV6]"));
        assert!(scrubbed_extra.contains("[REDACTED_PRIVATE_KEY]"));
    }
}
