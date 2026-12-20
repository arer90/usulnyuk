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
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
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
/// - `http://` uses pure-Rust `TcpStream` and is accepted only for loopback targets (a local relay),
///   because the alert and any bearer token would otherwise cross the network in clear text.
/// - `https://` delegates TLS to system `curl --proto =https` (zero Rust TLS crate bloat). The URL,
///   headers and body go to curl on stdin (`--config -`), so `ps` never shows the token.
pub fn send_webhook_alert(cfg: &WebhookConfig, incident: &GuardIncident) -> WebhookDispatchResult {
    let (body, content_type, preview) = format_scrubbed_alert(cfg, incident);

    if let Some(rest) = cfg.url.strip_prefix("http://") {
        let addr = match resolve_loopback_target(rest) {
            Ok(addr) => addr,
            Err(e) => {
                return WebhookDispatchResult {
                    delivered: false,
                    transport: "rejected".into(),
                    scrubbed_preview: preview,
                    detail: format!("plain http:// webhook refused: {e}"),
                }
            }
        };
        match post_http_plain(addr, rest, content_type, cfg.bearer_token.as_deref(), body.as_bytes()) {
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
        let (args, config) = https_curl_invocation(cfg, content_type, &body);
        let output = Command::new("curl")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(config.as_bytes())?;
                }
                child.wait_with_output()
            });
        match output {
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

/// The argv and the `--config -` stdin text for an HTTPS delivery through `curl`. Only fixed
/// options go in argv; the URL (Slack/Discord URLs embed a secret), headers and body go on stdin.
fn https_curl_invocation(cfg: &WebhookConfig, content_type: &str, body: &str) -> (Vec<String>, String) {
    let args = [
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
        "--config",
        "-",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut config = format!("url = {}\n", curl_quote(&cfg.url));
    config.push_str(&format!("header = {}\n", curl_quote(&format!("Content-Type: {content_type}"))));
    if let Some(tok) = &cfg.bearer_token {
        config.push_str(&format!("header = {}\n", curl_quote(&format!("Authorization: Bearer {tok}"))));
    }
    // data-raw, not data-binary: a body starting with `@` must never be read as a file name.
    config.push_str(&format!("data-raw = {}\n", curl_quote(body)));
    (args, config)
}

/// Quote a value for a curl config file (`\\`, `\"`, `\n`, `\r`, `\t`, `\v` escapes).
fn curl_quote(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0b}' => out.push_str("\\v"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Resolve the host of a plain `http://` URL and accept it only if it is a loopback address.
fn resolve_loopback_target(host_and_path: &str) -> std::io::Result<SocketAddr> {
    let host_port = host_and_path.split('/').next().unwrap_or("");
    let connect_target = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let addr = connect_target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "unresolvable host"))?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "only loopback hosts may use http://; use https:// for remote webhooks",
        ));
    }
    Ok(addr)
}

fn post_http_plain(
    addr: SocketAddr,
    host_and_path: &str,
    content_type: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> std::io::Result<String> {
    let (host_port, path) = match host_and_path.find('/') {
        Some(idx) => (&host_and_path[..idx], &host_and_path[idx..]),
        None => (host_and_path, "/"),
    };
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

    // Only the status line matters; never buffer more than 4 KiB of a reply.
    let mut resp = Vec::new();
    let _ = (&mut stream).take(4096).read_to_end(&mut resp);
    let resp = String::from_utf8_lossy(&resp);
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

    fn sample_incident() -> GuardIncident {
        GuardIncident {
            timestamp: Utc::now(),
            engine: "HWN".into(),
            severity: "CRITICAL".into(),
            code: "HWN_CANARY_LIVE_HIT".into(),
            target: "/tmp/x".into(),
            detail: "canary read".into(),
        }
    }

    #[test]
    fn https_curl_keeps_token_url_and_body_out_of_argv() {
        let cfg = WebhookConfig {
            url: "https://hooks.example.test/services/SECRET-PATH".into(),
            format: WebhookFormat::GenericJson,
            privacy: PrivacyMode::StrictAnonymous,
            bearer_token: Some("relay-tok-123".into()),
            min_severity: "CRITICAL".into(),
        };
        let body = r#"{"detail":"say \"hi\"\n@etc"}"#;
        let (args, config) = https_curl_invocation(&cfg, "application/json", body);
        let argv = args.join(" ");
        assert!(!argv.contains("relay-tok-123"), "token in argv: {argv}");
        assert!(!argv.contains("SECRET-PATH"), "url in argv: {argv}");
        assert!(!argv.contains("hi"), "body in argv: {argv}");
        assert!(config.contains("relay-tok-123") && config.contains("SECRET-PATH"));
    }

    #[test]
    fn curl_config_delivers_body_byte_exact() {
        if Command::new("curl").arg("--version").output().is_err() {
            return; // no curl on this machine
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            // Give up after 5 s so a curl that never connects fails the test instead of hanging it.
            listener.set_nonblocking(true).unwrap();
            let t0 = std::time::Instant::now();
            let mut s = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(_) if t0.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(20)),
                    Err(_) => return String::new(),
                }
            };
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap_or(0);
                    if rest.len() >= len {
                        break;
                    }
                }
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            String::from_utf8_lossy(&raw).to_string()
        });
        let cfg = WebhookConfig {
            url: format!("http://{addr}/hook"),
            format: WebhookFormat::GenericJson,
            privacy: PrivacyMode::StrictAnonymous,
            bearer_token: Some("tok \"quoted\" \\ back".into()),
            min_severity: "CRITICAL".into(),
        };
        let body = "@not-a-file {\"a\":\"b\\\\c\"}\nline2\ttab";
        let (_, config) = https_curl_invocation(&cfg, "text/plain", body);
        let mut child = Command::new("curl")
            .args(["--silent", "--max-time", "5", "--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(config.as_bytes()).unwrap();
        let _ = child.wait();
        let received = srv.join().unwrap();
        assert!(received.starts_with("POST /hook "), "{received:?}");
        assert!(received.contains("Authorization: Bearer tok \"quoted\" \\ back"), "{received:?}");
        assert!(received.ends_with(body), "{received:?}");
    }

    #[test]
    fn plain_http_webhook_is_refused_for_non_loopback_hosts() {
        let cfg = WebhookConfig {
            url: "http://192.0.2.1/alert".into(),
            format: WebhookFormat::GenericJson,
            privacy: PrivacyMode::StrictAnonymous,
            bearer_token: Some("relay-tok-123".into()),
            min_severity: "CRITICAL".into(),
        };
        let res = send_webhook_alert(&cfg, &sample_incident());
        assert_eq!(res.transport, "rejected", "{res:?}");
    }

    #[test]
    fn plain_http_response_read_is_capped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n");
            let t0 = std::time::Instant::now();
            let chunk = [b'x'; 1024];
            while t0.elapsed() < Duration::from_secs(20) && s.write_all(&chunk).is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let cfg = WebhookConfig {
            url: format!("http://{addr}/alert"),
            format: WebhookFormat::GenericJson,
            privacy: PrivacyMode::StrictAnonymous,
            bearer_token: None,
            min_severity: "CRITICAL".into(),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(send_webhook_alert(&cfg, &sample_incident()).delivered);
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    }
}
