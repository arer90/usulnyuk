//! Opt-in Emergency Alert Webhook Dispatcher (`usn-guard::webhook`)
//!
//! Zero-telemetry by default: this module is **never** invoked unless the operator
//! explicitly configures a webhook URL (`--alert-webhook`).
//!
//! Privacy guarantee: every outgoing alert passes through `PrivacyScrubber`
//! (default `StrictAnonymous`) BEFORE leaving the host so usernames, IPs,
//! emails, PEM keys, and API tokens are never leaked to chat channels.

use crate::GuardIncident;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::Duration;
use usn_privacy::{PrivacyMode, PrivacyScrubber};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    Auto,
    Slack,
    Discord,
    Ntfy,
    GenericJson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub url: String,
    pub format: WebhookFormat,
    pub privacy: PrivacyMode,
    /// Optional Bearer/Authorization header token (e.g., for private ntfy or SIEM relay).
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Minimum severity to dispatch ("CRITICAL" or "HIGH"; default "CRITICAL").
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
}

fn default_min_severity() -> String {
    "CRITICAL".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDispatchResult {
    pub delivered: bool,
    pub transport: String,
    pub scrubbed_preview: String,
    pub detail: String,
}

impl WebhookConfig {
    pub fn should_dispatch(&self, severity: &str) -> bool {
        let min = self.min_severity.to_ascii_uppercase();
        let sev = severity.to_ascii_uppercase();
        if min == "HIGH" {
            sev == "CRITICAL" || sev == "HIGH"
        } else {
            sev == "CRITICAL"
        }
    }

    pub fn resolved_format(&self) -> WebhookFormat {
        if self.format != WebhookFormat::Auto {
            return self.format;
        }
        let u = self.url.to_ascii_lowercase();
        if u.contains("hooks.slack.com") {
            WebhookFormat::Slack
        } else if u.contains("discord.com/api/webhooks") || u.contains("discordapp.com/api/webhooks") {
            WebhookFormat::Discord
        } else if u.contains("ntfy.sh") || u.contains("/ntfy") {
            WebhookFormat::Ntfy
        } else {
            WebhookFormat::GenericJson
        }
    }
}

/// Build an anonymized payload string & content-type for the chosen webhook target.
pub fn format_scrubbed_alert(cfg: &WebhookConfig, incident: &GuardIncident) -> (String, &'static str, String) {
    let scrubber = PrivacyScrubber::new(cfg.privacy);
    let safe_target = scrubber.scrub_str(&incident.target);
    let safe_detail = scrubber.scrub_str(&incident.detail);
    let summary = format!(
        "[Usulnyuk/{}/{}] {} | target={} | {}",
        incident.engine, incident.severity, incident.code, safe_target, safe_detail
    );

    match cfg.resolved_format() {
        WebhookFormat::Slack => {
            let body = serde_json::json!({ "text": summary }).to_string();
            (body, "application/json", summary)
        }
        WebhookFormat::Discord => {
            let body = serde_json::json!({ "content": summary }).to_string();
            (body, "application/json", summary)
        }
        WebhookFormat::Ntfy => (summary.clone(), "text/plain; charset=utf-8", summary),
        WebhookFormat::GenericJson | WebhookFormat::Auto => {
            let body = serde_json::json!({
                "service": "usulnyuk",
                "timestamp": incident.timestamp.to_rfc3339(),
                "engine": incident.engine,
                "severity": incident.severity,
                "code": incident.code,
                "target": safe_target,
                "detail": safe_detail,
                "privacy_mode": format!("{:?}", cfg.privacy),
            })
            .to_string();
            (body, "application/json", summary)
        }
    }
}

/// Dispatch an anonymized incident alert.
/// - `http://` uses pure-Rust `TcpStream` (zero external binaries, works on LAN / air-gapped relays).
/// - `https://` delegates TLS to system `curl --proto =https` (zero Rust TLS crate bloat).
pub fn send_webhook_alert(cfg: &WebhookConfig, incident: &GuardIncident) -> WebhookDispatchResult {
    let (body, content_type, preview) = format_scrubbed_alert(cfg, incident);

    if let Some(rest) = cfg.url.strip_prefix("http://") {
        match post_http_plain(rest, content_type, cfg.bearer_token.as_deref(), body.as_bytes()) {
            Ok(status) => WebhookDispatchResult {
                delivered: status.starts_with("HTTP/1.1 2") || status.starts_with("HTTP/1.0 2"),
                transport: "rust-tcp-http".into(),
                scrubbed_preview: preview,
                detail: status,
            },
            Err(e) => WebhookDispatchResult {
                delivered: false,
                transport: "rust-tcp-http".into(),
                scrubbed_preview: preview,
                detail: format!("HTTP delivery failed: {e}"),
            },
        }
    } else if cfg.url.starts_with("https://") {
        let mut cmd = Command::new("curl");
        cmd.args([
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "5",
            "--silent",
            "--show-error",
            "--fail",
            "-X",
            "POST",
            "-H",
            &format!("Content-Type: {content_type}"),
        ]);
        if let Some(tok) = &cfg.bearer_token {
            cmd.args(["-H", &format!("Authorization: Bearer {tok}")]);
        }
        cmd.args(["--data-binary", &body, &cfg.url]);
        match cmd.output() {
            Ok(out) if out.status.success() => WebhookDispatchResult {
                delivered: true,
                transport: "system-curl-https".into(),
                scrubbed_preview: preview,
                detail: "HTTPS webhook delivered (2xx)".into(),
            },
            Ok(out) => WebhookDispatchResult {
                delivered: false,
                transport: "system-curl-https".into(),
                scrubbed_preview: preview,
                detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            },
            Err(e) => WebhookDispatchResult {
                delivered: false,
                transport: "system-curl-https".into(),
                scrubbed_preview: preview,
                detail: format!("curl unavailable for HTTPS webhook: {e}"),
            },
        }
    } else {
        WebhookDispatchResult {
            delivered: false,
            transport: "rejected".into(),
            scrubbed_preview: preview,
            detail: "Webhook URL must start with http:// or https://".into(),
        }
    }
}

fn post_http_plain(
    host_and_path: &str,
    content_type: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> std::io::Result<String> {
    let (host_port, path) = match host_and_path.find('/') {
        Some(idx) => (&host_and_path[..idx], &host_and_path[idx..]),
        None => (host_and_path, "/"),
    };
    let connect_target = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let addr = connect_target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "unresolvable host"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let auth_line = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: {content_type}\r\n{auth_line}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut payload = Vec::with_capacity(req.len() + body.len());
    payload.extend_from_slice(req.as_bytes());
    payload.extend_from_slice(body);
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    Ok(resp.lines().next().unwrap_or("no response").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::net::TcpListener;

    #[test]
    fn webhook_scrubs_pii_and_delivers_over_local_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let (mut s, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut raw = String::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                raw.push_str(&line);
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body_buf = vec![0u8; content_len];
            reader.read_exact(&mut body_buf).unwrap();
            raw.push_str(&String::from_utf8_lossy(&body_buf));
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            raw
        });

        let cfg = WebhookConfig {
            url: format!("http://{addr}/alert"),
            format: WebhookFormat::GenericJson,
            privacy: PrivacyMode::StrictAnonymous,
            bearer_token: Some("relay-tok-123".into()),
            min_severity: "CRITICAL".into(),
        };
        let inc = GuardIncident {
            timestamp: Utc::now(),
            engine: "HWN".into(),
            severity: "CRITICAL".into(),
            code: "HWN_CANARY_LIVE_HIT".into(),
            target: "/Users/alice/secret/.env".into(),
            detail: "Attacker from 203.0.113.99 stole sk-live-9999999999999999".into(),
        };

        let res = send_webhook_alert(&cfg, &inc);
        let received = srv.join().unwrap();

        assert!(res.delivered);
        assert!(received.contains("Authorization: Bearer relay-tok-123"));
        assert!(received.contains("HWN_CANARY_LIVE_HIT"));
        // Strict PII scrubbing verified before transmission!
        assert!(!received.contains("alice"));
        assert!(!received.contains("203.0.113.99"));
        assert!(!received.contains("sk-live-9999999999999999"));
    }
}
