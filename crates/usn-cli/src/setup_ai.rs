//! One-Click Safe AI Client Auto-Integrator (`usn setup-ai`)
//!
//! Safely registers Usulnyuk (`usn`) MCP server and universal `SKILL.md` across:
//! - Claude Desktop (`claude_desktop_config.json`)
//! - Claude Code (`~/.claude.json` + `~/.claude/skills/usulnyuk-security/SKILL.md`)
//! - Gemini CLI & Antigravity (`~/.gemini/settings.json` + `~/.gemini/skills/usulnyuk-security/SKILL.md`)
//! - Cursor (`~/.cursor/mcp.json`)
//! - Hermes Agent (`~/.hermes/usulnyuk_mcp.yaml`)
//! - Universal Agent Skill (`~/.agents/skills/usulnyuk-security/SKILL.md`)
//!
//! Safety guarantees:
//! - Always defaults to `--scope readonly --privacy strict`
//! - Never overwrites or drops existing `mcpServers` entries (strict JSON merge)
//! - Automatically saves a timestamped `.bak` backup before modifying any existing file
//! - Supports `--dry-run` to preview every path without writing a single byte

use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

const EMBEDDED_SKILL_MD: &str = include_str!("../../../integrations/skill/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiTarget {
    All,
    ClaudeDesktop,
    ClaudeCode,
    Gemini,
    Antigravity,
    Codex,
    Cursor,
    Hermes,
    Skill,
}

#[derive(Debug, Clone)]
pub struct SetupAiOptions {
    pub target: AiTarget,
    pub scope: String,
    pub privacy: String,
    pub dry_run: bool,
    pub usn_bin: String,
    pub home_override: Option<PathBuf>,
    /// When true, only configure AI clients whose parent app/config directory already exists on disk.
    pub detected_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedAiClient {
    pub target: String,
    pub detected: bool,
    pub probe_path: String,
}

/// Detect which AI clients are already installed on this machine without touching any files.
pub fn detect_installed_ai_clients(home_override: Option<&Path>) -> anyhow::Result<Vec<DetectedAiClient>> {
    let home = resolve_home(home_override)?;
    let claude_dir = claude_desktop_config_path(&home)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".config").join("Claude"));
    let probes = vec![
        ("claude-desktop", claude_dir),
        ("claude-code", home.join(".claude")),
        ("gemini-antigravity", home.join(".gemini")),
        ("codex", home.join(".codex")),
        ("cursor", home.join(".cursor")),
        ("hermes", home.join(".hermes")),
        ("universal-skill", home.join(".agents")),
    ];
    Ok(probes
        .into_iter()
        .map(|(name, p)| DetectedAiClient {
            target: name.into(),
            detected: p.exists(),
            probe_path: p.display().to_string(),
        })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupActionRecord {
    pub platform: String,
    pub path: String,
    pub action: String,
    pub backup_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupAiSummary {
    pub dry_run: bool,
    pub scope: String,
    pub privacy: String,
    pub usn_bin: String,
    pub actions: Vec<SetupActionRecord>,
}

fn resolve_home(override_dir: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(h) = override_dir {
        return Ok(h.to_path_buf());
    }
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    anyhow::bail!("Could not determine home directory (HOME / USERPROFILE unset)")
}

fn claude_desktop_config_path(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.is_empty() {
                return PathBuf::from(appdata)
                    .join("Claude")
                    .join("claude_desktop_config.json");
            }
        }
        home.join("AppData")
            .join("Roaming")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(".config")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
}

fn merge_mcp_json_file(
    platform: &str,
    path: &Path,
    usn_bin: &str,
    scope: &str,
    privacy: &str,
    dry_run: bool,
) -> anyhow::Result<SetupActionRecord> {
    let mut root: Value = if path.exists() {
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    if !root.is_object() {
        root = json!({});
    }
    let obj = root.as_object_mut().unwrap();
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()));
    if !servers.is_object() {
        *servers = Value::Object(Map::new());
    }
    servers.as_object_mut().unwrap().insert(
        "usulnyuk".to_string(),
        json!({
            "command": usn_bin,
            "args": ["mcp", "serve", "--scope", scope, "--privacy", privacy]
        }),
    );

    if dry_run {
        return Ok(SetupActionRecord {
            platform: platform.into(),
            path: path.display().to_string(),
            action: if path.exists() {
                "would_merge_with_backup".into()
            } else {
                "would_create".into()
            },
            backup_path: None,
        });
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup_path = if path.exists() {
        let bak = PathBuf::from(format!(
            "{}.bak.{}",
            path.display(),
            Utc::now().format("%Y%m%d%H%M%S")
        ));
        fs::copy(path, &bak)?;
        Some(bak.display().to_string())
    } else {
        None
    };

    fs::write(path, serde_json::to_string_pretty(&root)?)?;
    Ok(SetupActionRecord {
        platform: platform.into(),
        path: path.display().to_string(),
        action: if backup_path.is_some() {
            "merged_mcp_server".into()
        } else {
            "created_mcp_config".into()
        },
        backup_path,
    })
}

/// Shell command for a hook, quoting the binary path when it contains spaces.
fn hook_command(usn_bin: &str, sub: &str) -> String {
    if usn_bin.contains(' ') {
        format!("\"{usn_bin}\" hook {sub}")
    } else {
        format!("{usn_bin} hook {sub}")
    }
}

fn is_usn_hook(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hs| hs.iter().any(|h| h.get("command").and_then(Value::as_str).is_some_and(|c| c.contains(" hook ") && c.contains("pre-tool-use"))))
}

/// Merge a `PreToolUse` hook into a hooks file without touching the user's other hooks.
/// `group`: `None` = Claude Code / Codex layout (`hooks.PreToolUse[]`), `Some(name)` =
/// Antigravity layout (`<name>.PreToolUse[]`). A previous usn entry is replaced, so re-running
/// is idempotent. An existing file that is not valid JSON is left alone.
fn merge_hook_file(platform: &str, path: &Path, group: Option<&str>, entry: Value, dry_run: bool) -> anyhow::Result<SetupActionRecord> {
    let record = |action: &str, backup_path: Option<String>| SetupActionRecord {
        platform: platform.into(),
        path: path.display().to_string(),
        action: action.into(),
        backup_path,
    };
    let mut root: Value = if path.exists() {
        match serde_json::from_str(&fs::read_to_string(path)?) {
            Ok(v @ Value::Object(_)) => v,
            _ => return Ok(record("skipped_unparseable_existing_file", None)),
        }
    } else {
        json!({})
    };
    let obj = root.as_object_mut().expect("object checked above");
    let container = obj.entry(group.unwrap_or("hooks")).or_insert_with(|| json!({}));
    if !container.is_object() {
        return Ok(record("skipped_unexpected_layout", None));
    }
    let list = container.as_object_mut().unwrap().entry("PreToolUse").or_insert_with(|| json!([]));
    let Some(arr) = list.as_array_mut() else {
        return Ok(record("skipped_unexpected_layout", None));
    };
    arr.retain(|e| !is_usn_hook(e));
    arr.push(entry);
    if dry_run {
        return Ok(record(if path.exists() { "would_merge_hook_with_backup" } else { "would_create_hook" }, None));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup_path = if path.exists() {
        let bak = PathBuf::from(format!("{}.bak.{}", path.display(), Utc::now().format("%Y%m%d%H%M%S")));
        fs::copy(path, &bak)?;
        Some(bak.display().to_string())
    } else {
        None
    };
    fs::write(path, serde_json::to_string_pretty(&root)?)?;
    Ok(record(if backup_path.is_some() { "merged_pretooluse_hook" } else { "created_hook_config" }, backup_path))
}

fn write_text_config(
    platform: &str,
    path: &Path,
    content: &str,
    dry_run: bool,
) -> anyhow::Result<SetupActionRecord> {
    if dry_run {
        return Ok(SetupActionRecord {
            platform: platform.into(),
            path: path.display().to_string(),
            action: if path.exists() {
                "would_update_with_backup".into()
            } else {
                "would_create".into()
            },
            backup_path: None,
        });
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup_path = if path.exists() {
        let bak = PathBuf::from(format!(
            "{}.bak.{}",
            path.display(),
            Utc::now().format("%Y%m%d%H%M%S")
        ));
        fs::copy(path, &bak)?;
        Some(bak.display().to_string())
    } else {
        None
    };
    fs::write(path, content)?;
    Ok(SetupActionRecord {
        platform: platform.into(),
        path: path.display().to_string(),
        action: if backup_path.is_some() {
            "updated".into()
        } else {
            "installed".into()
        },
        backup_path,
    })
}

pub fn run_setup_ai(opts: SetupAiOptions) -> anyhow::Result<SetupAiSummary> {
    let home = resolve_home(opts.home_override.as_deref())?;
    let mut actions = Vec::new();
    let want = |t: AiTarget| opts.target == AiTarget::All || opts.target == t;
    let should_apply = |probe: &Path| !opts.detected_only || probe.exists();

    if want(AiTarget::ClaudeDesktop) {
        let p = claude_desktop_config_path(&home);
        let probe = p.parent().unwrap_or(&home);
        if should_apply(probe) {
            actions.push(merge_mcp_json_file(
                "claude-desktop",
                &p,
                &opts.usn_bin,
                &opts.scope,
                &opts.privacy,
                opts.dry_run,
            )?);
        }
    }

    if want(AiTarget::ClaudeCode)
        && (should_apply(&home.join(".claude")) || should_apply(&home.join(".claude.json")))
    {
        actions.push(merge_mcp_json_file(
            "claude-code-mcp",
            &home.join(".claude.json"),
            &opts.usn_bin,
            &opts.scope,
            &opts.privacy,
            opts.dry_run,
        )?);
        actions.push(merge_hook_file(
            "claude-code-hook",
            &home.join(".claude").join("settings.json"),
            None,
            json!({
                "matcher": "Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|WebFetch|mcp__.*",
                "hooks": [{ "type": "command", "command": hook_command(&opts.usn_bin, "claude-pre-tool-use"), "timeout": 10 }]
            }),
            opts.dry_run,
        )?);
        actions.push(write_text_config(
            "claude-code-skill",
            &home
                .join(".claude")
                .join("skills")
                .join("usulnyuk-security")
                .join("SKILL.md"),
            EMBEDDED_SKILL_MD,
            opts.dry_run,
        )?);
    }

    if (want(AiTarget::Gemini) || want(AiTarget::Antigravity)) && should_apply(&home.join(".gemini"))
    {
        actions.push(merge_mcp_json_file(
            "gemini-cli-mcp",
            &home.join(".gemini").join("settings.json"),
            &opts.usn_bin,
            &opts.scope,
            &opts.privacy,
            opts.dry_run,
        )?);
        actions.push(write_text_config(
            "gemini-antigravity-skill",
            &home
                .join(".gemini")
                .join("skills")
                .join("usulnyuk-security")
                .join("SKILL.md"),
            EMBEDDED_SKILL_MD,
            opts.dry_run,
        )?);
    }

    if want(AiTarget::Antigravity) && should_apply(&home.join(".gemini")) {
        actions.push(merge_hook_file(
            "antigravity-hook",
            &home.join(".gemini").join("config").join("hooks.json"),
            Some("usulnyuk"),
            json!({
                "matcher": "run_command|read_file|write_file|edit_file|view_file|write_to_file|replace_file_content|multi_replace_file_content|call_mcp_tool|mcp_.*",
                "hooks": [{ "type": "command", "command": hook_command(&opts.usn_bin, "antigravity-pre-tool-use"), "timeout": 10 }]
            }),
            opts.dry_run,
        )?);
    }

    if want(AiTarget::Codex) && should_apply(&home.join(".codex")) {
        actions.push(merge_hook_file(
            "codex-hook",
            &home.join(".codex").join("hooks.json"),
            None,
            json!({
                "matcher": "^(Bash|apply_patch|mcp__.*)$",
                "hooks": [{
                    "type": "command",
                    "command": hook_command(&opts.usn_bin, "codex-pre-tool-use"),
                    "statusMessage": "usulnyuk: checking tool call",
                    "timeout": 10
                }]
            }),
            opts.dry_run,
        )?);
    }

    if want(AiTarget::Cursor) && should_apply(&home.join(".cursor")) {
        actions.push(merge_mcp_json_file(
            "cursor-mcp",
            &home.join(".cursor").join("mcp.json"),
            &opts.usn_bin,
            &opts.scope,
            &opts.privacy,
            opts.dry_run,
        )?);
    }

    if want(AiTarget::Hermes) && should_apply(&home.join(".hermes")) {
        let yaml = format!(
            "# Usulnyuk (usn) Hermes Agent MCP Configuration\nmcp_servers:\n  usulnyuk:\n    command: \"{}\"\n    args: [\"mcp\", \"serve\", \"--scope\", \"{}\", \"--privacy\", \"{}\"]\n",
            opts.usn_bin, opts.scope, opts.privacy
        );
        actions.push(write_text_config(
            "hermes-agent-mcp",
            &home.join(".hermes").join("usulnyuk_mcp.yaml"),
            &yaml,
            opts.dry_run,
        )?);
    }

    if want(AiTarget::Skill) && should_apply(&home.join(".agents")) {
        actions.push(write_text_config(
            "universal-agent-skill",
            &home
                .join(".agents")
                .join("skills")
                .join("usulnyuk-security")
                .join("SKILL.md"),
            EMBEDDED_SKILL_MD,
            opts.dry_run,
        )?);
    }

    Ok(SetupAiSummary {
        dry_run: opts.dry_run,
        scope: opts.scope,
        privacy: opts.privacy,
        usn_bin: opts.usn_bin,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_install_for_claude_code_codex_antigravity_and_keep_user_hooks() {
        let home = std::env::temp_dir().join(format!("usn_setup_hooks_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        for d in [".claude", ".codex", ".gemini"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        // The user's own hook must survive, and running twice must not duplicate ours.
        fs::write(
            home.join(".claude/settings.json"),
            r#"{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-linter"}]}]}}"#,
        )
        .unwrap();
        fs::write(home.join(".codex/hooks.json"), "not json {").unwrap();
        let run = |target| {
            run_setup_ai(SetupAiOptions {
                target,
                scope: "readonly".into(),
                privacy: "strict".into(),
                dry_run: false,
                usn_bin: "C:/Program Files/usn/usn.exe".into(),
                home_override: Some(home.clone()),
                detected_only: true,
            })
            .unwrap()
        };
        for _ in 0..2 {
            run(AiTarget::ClaudeCode);
            run(AiTarget::Antigravity);
        }
        let claude: Value = serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap()).unwrap();
        let pre = claude["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(claude["model"], "x");
        assert_eq!(pre.len(), 2);
        assert!(pre[1]["hooks"][0]["command"].as_str().unwrap().starts_with("\"C:/Program Files/usn/usn.exe\" hook claude-pre-tool-use"));
        let ag: Value = serde_json::from_str(&fs::read_to_string(home.join(".gemini/config/hooks.json")).unwrap()).unwrap();
        assert_eq!(ag["usulnyuk"]["PreToolUse"].as_array().unwrap().len(), 1);
        // An unparseable existing Codex file is left untouched.
        let codex = run(AiTarget::Codex);
        assert!(codex.actions.iter().any(|a| a.action == "skipped_unparseable_existing_file"));
        assert_eq!(fs::read_to_string(home.join(".codex/hooks.json")).unwrap(), "not json {");
        fs::write(home.join(".codex/hooks.json"), "{}").unwrap();
        run(AiTarget::Codex);
        let cx: Value = serde_json::from_str(&fs::read_to_string(home.join(".codex/hooks.json")).unwrap()).unwrap();
        assert!(cx["hooks"]["PreToolUse"][0]["hooks"][0]["command"].as_str().unwrap().ends_with("codex-pre-tool-use"));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn setup_ai_merges_existing_mcp_servers_creates_backup_and_installs_skills() {
        let tmp_home = std::env::temp_dir().join(format!("usn_setup_ai_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_home);
        fs::create_dir_all(&tmp_home).unwrap();

        // Pre-existing Claude Code config with another user MCP server that MUST be preserved!
        let existing_claude = tmp_home.join(".claude.json");
        fs::write(
            &existing_claude,
            r#"{"mcpServers":{"existing-db":{"command":"sqlite-mcp","args":[]}}}"#,
        )
        .unwrap();

        // 1. Dry-run touches nothing
        let dry = run_setup_ai(SetupAiOptions {
            target: AiTarget::All,
            scope: "readonly".into(),
            privacy: "strict".into(),
            dry_run: true,
            usn_bin: "usn".into(),
            home_override: Some(tmp_home.clone()),
            detected_only: false,
        })
        .unwrap();
        assert!(dry.dry_run);
        assert!(dry.actions.len() >= 6);
        assert!(!tmp_home.join(".hermes").exists());

        // 1b. detected_only mode skips non-installed clients (only touches .claude.json)
        let det_only = run_setup_ai(SetupAiOptions {
            target: AiTarget::All,
            scope: "readonly".into(),
            privacy: "strict".into(),
            dry_run: true,
            usn_bin: "usn".into(),
            home_override: Some(tmp_home.clone()),
            detected_only: true,
        })
        .unwrap();
        // Only Claude Code is detected: its MCP entry, pre-tool-use hook and skill.
        // Claude Desktop is left out: on Windows its config sits under the real %APPDATA%,
        // outside home_override, so it is found only on machines that have it installed.
        let mut det_platforms: Vec<&str> = det_only
            .actions
            .iter()
            .map(|a| a.platform.as_str())
            .filter(|p| *p != "claude-desktop")
            .collect();
        det_platforms.sort_unstable();
        assert_eq!(det_platforms, ["claude-code-hook", "claude-code-mcp", "claude-code-skill"]);

        // 2. Real apply preserves existing-db, creates backup, and installs SKILL.md
        let applied = run_setup_ai(SetupAiOptions {
            target: AiTarget::All,
            scope: "readonly".into(),
            privacy: "strict".into(),
            dry_run: false,
            usn_bin: "usn".into(),
            home_override: Some(tmp_home.clone()),
            detected_only: false,
        })
        .unwrap();
        let claude_rec = applied
            .actions
            .iter()
            .find(|a| a.platform == "claude-code-mcp")
            .unwrap();
        assert!(claude_rec.backup_path.is_some());

        let merged: Value = serde_json::from_str(&fs::read_to_string(&existing_claude).unwrap()).unwrap();
        assert!(merged["mcpServers"]["existing-db"].is_object());
        assert_eq!(merged["mcpServers"]["usulnyuk"]["command"], "usn");
        assert!(tmp_home
            .join(".gemini")
            .join("skills")
            .join("usulnyuk-security")
            .join("SKILL.md")
            .exists());
        assert!(tmp_home.join(".hermes").join("usulnyuk_mcp.yaml").exists());

        let _ = fs::remove_dir_all(&tmp_home);
    }
}
