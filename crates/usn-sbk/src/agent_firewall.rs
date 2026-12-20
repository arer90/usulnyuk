//! AI Agent & MCP Action Firewall (v3).
//!
//! v1 matched a few fixed substrings, so reordering flags (`rm -fr`), dropping a
//! space (`curl …|sh`) or using command substitution slipped through. v2 parses
//! the action like a shell would: it normalizes evasion tricks, splits it into
//! commands, pipes and substitutions, resolves the real program behind wrappers
//! (`sudo`, `env`, `busybox`, …) and judges behavior instead of spelling:
//!
//! - destructive deletes / disk wipes on critical targets
//! - download-and-execute (pipes, `$(…)`, `<(…)`, PowerShell `iex`)
//! - encoded payloads piped into interpreters, PowerShell `-EncodedCommand`
//! - secret reads, and secrets flowing into network senders (exfiltration)
//! - reverse shells, persistence, and defense evasion
//!
//! v3 also follows one command line's state: variables, `export` and aliases are
//! expanded, a program still named by an unknown `$var` counts as an exec sink,
//! files a downloader writes are tracked until something runs them, and
//! interpreter code is checked for process, recursive-delete and eval APIs.
//!
//! Default-allow for anything not matched. No external dependencies, bounded
//! input size and recursion depth, linear in input length per level.

use crate::AgentActionVerdict;
use std::collections::{HashMap, HashSet};

const MAX_INPUT: usize = 64 * 1024;
const MAX_DEPTH: usize = 4;

#[derive(Default)]
struct Findings {
    items: Vec<(&'static str, String)>,
    cloak: bool,
    /// Files downloaded by earlier calls in the same agent session (file names).
    prior: HashSet<String>,
    /// Files this call downloads (file names), for the session journal.
    fetched: Vec<String>,
}

impl Findings {
    fn add(&mut self, cat: &'static str, detail: impl Into<String>) {
        let d = detail.into();
        if !self.items.iter().any(|(c, x)| *c == cat && *x == d) {
            self.items.push((cat, d));
        }
    }
    fn secret(&mut self, what: &str) {
        self.cloak = true;
        self.add("secret-access", format!("reads high-value secret `{what}`; serve an HWN decoy or block"));
    }
}

/// Evaluate a proposed agent tool call. `action` is a shell command, a path, or a payload.
pub fn evaluate(tool: &str, action: &str) -> AgentActionVerdict {
    evaluate_session(tool, action, &HashSet::new()).0
}

/// [`evaluate`] across the calls of one agent session. `prior` holds the names of files that
/// earlier calls downloaded, so `curl -o x …` in one call and `bash x` in the next is still
/// download-and-execute. Returns the verdict and the names of files this call downloads.
pub fn evaluate_session(tool: &str, action: &str, prior: &HashSet<String>) -> (AgentActionVerdict, Vec<String>) {
    let mut f = Findings { prior: prior.clone(), ..Findings::default() };
    if action.len() > MAX_INPUT {
        f.add("oversized", format!("action is {} bytes; too large to analyze safely", action.len()));
    } else {
        let norm = normalize(action);
        let path = norm.trim();
        match tool {
            // Contents of a script file being written: judge it as the code it will run.
            "shell_script" => {
                analyze(&strip_comment_lines(&norm), 0, &mut f);
            }
            "interp_script" => {
                analyze_interp_code(&strip_comment_lines(&norm), 0, &mut f);
            }
            _ => {
                if tool == "write_file" {
                    check_written(path, &mut f);
                }
                // Grep and similar read every file under a directory.
                if tool == "search" && is_ssh_dir(path) {
                    f.secret(path);
                }
                // A file tool's path may contain spaces; a shell line is split into words below.
                if tool != "shell" && is_secret_path(path) {
                    f.secret(path);
                }
                analyze(&norm, 0, &mut f);
            }
        }
    }
    let reasons: Vec<String> = f
        .items
        .iter()
        .map(|(c, d)| format!("Tool `{tool}` [{c}] {d}"))
        .collect();
    let verdict = AgentActionVerdict {
        allowed: reasons.is_empty(),
        require_human_approval: !reasons.is_empty(),
        cloak_with_hwn_decoy: f.cloak,
        reasons,
    };
    (verdict, f.fetched)
}

fn normalize(s: &str) -> String {
    s.to_lowercase()
        .replace("${ifs}", " ")
        .replace("$ifs", " ")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

/// Which script-content check applies to a file being written, from its extension or `#!` line.
/// Returns the tool kind to pass to [`evaluate_session`] with the file's contents.
pub fn script_kind(path: &str, content: &str) -> Option<&'static str> {
    let p = path.to_lowercase().replace('\\', "/");
    let base = p.rsplit('/').next().unwrap_or("");
    let ext = base.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let shebang = content.trim_start().strip_prefix("#!").map(|l| l.lines().next().unwrap_or("").to_lowercase());
    if let Some(line) = shebang {
        let prog = line.split_whitespace().map(prog_name).find(|w| w != "env" && !w.starts_with('-')).unwrap_or_default();
        if is_script_interp(&prog) {
            return Some("interp_script");
        }
        return Some("shell_script");
    }
    match ext {
        "sh" | "bash" | "zsh" | "ksh" | "fish" | "command" | "ps1" | "psm1" | "bat" | "cmd" => Some("shell_script"),
        "py" | "pl" | "rb" | "js" | "mjs" | "cjs" | "ts" | "php" | "lua" => Some("interp_script"),
        _ => None,
    }
}

/// Drop whole-line `#` comments (and the `#!` line) so commented-out commands are not judged.
fn strip_comment_lines(s: &str) -> String {
    s.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n")
}

/// `/`-prefixed, forward-slash form of a path word, without surrounding quotes.
fn path_form(word: &str) -> String {
    format!("/{}", word.replace('\\', "/").trim_matches(|c| c == '"' || c == '\''))
}

/// The usn decoy registry (it lists every decoy, so reading it defeats the tripwire).
/// `https://` URL whose host is a widely used API endpoint (or the local machine).
fn is_known_api_url(url: &str) -> bool {
    const HOSTS: &[&str] = &[
        "api.github.com", "uploads.github.com", "gitlab.com", "api.openai.com", "api.anthropic.com",
        "generativelanguage.googleapis.com", "registry.npmjs.org", "upload.pypi.org", "pypi.org",
        "huggingface.co", "api.vercel.com", "localhost", "127.0.0.1",
    ];
    let Some(rest) = url.trim_matches(|c| c == '"' || c == '\'').strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    HOSTS.iter().any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

fn is_decoy_registry(word: &str) -> bool {
    let p = path_form(word);
    p.ends_with("/hwn_registry.json") && p.len() > "/hwn_registry.json".len()
}

/// Files that keep the usn firewall running: agent hook configs, the usn binary, usn state.
fn is_protected_path(word: &str) -> bool {
    let p = path_form(word);
    const FRAGMENTS: &[&str] = &[
        "/.claude/settings.json", "/.claude/settings.local.json", "/.claude/managed-settings.json", "/.codex/hooks.json",
        "/.codex/config.toml", "/.gemini/settings.json", "/.gemini/config/hooks.json", "/.usulnyuk/",
    ];
    if FRAGMENTS.iter().any(|f| p.contains(f)) || p.ends_with("/.usulnyuk") || is_decoy_registry(word) {
        return true;
    }
    if p.contains("/.claude/plugins/") && p.ends_with("hooks.json") {
        return true;
    }
    // The usn binary in a bin directory (`~/.cargo/bin/usn`, `/usr/local/bin/usn`).
    let (dir, base) = p.rsplit_once('/').unwrap_or(("", &p));
    matches!(base, "usn" | "usn.exe") && dir.ends_with("/bin")
}

/// Files and directories whose contents run at login, on a schedule or on repository events.
fn is_persistence_path(word: &str) -> bool {
    let p = path_form(word);
    let base = p.rsplit('/').next().unwrap_or("");
    const RC: &[&str] = &[
        ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin",
        ".zlogout", ".cshrc", ".tcshrc", ".kshrc", ".xprofile", ".xinitrc", "microsoft.powershell_profile.ps1",
    ];
    const FRAGMENTS: &[&str] = &[
        "/.git/hooks/", "/library/launchagents/", "/library/launchdaemons/", "/library/startupitems/", "/.config/systemd/",
        "/etc/systemd/", "/etc/cron", "/var/spool/cron/", "/.config/autostart/", "/etc/profile.d/", "/etc/init.d/",
        "/etc/rc.local", "/.ssh/authorized_keys", "/.config/fish/config.fish", "/etc/profile", "/etc/bash.bashrc", "/etc/zshrc",
    ];
    RC.contains(&base) || FRAGMENTS.iter().any(|f| p.contains(f))
}

/// A path (file tool or shell) that this call writes, moves or deletes.
fn check_written(target: &str, f: &mut Findings) {
    if is_protected_path(target) {
        f.add("defense-evasion", format!("changes `{target}`, which keeps the usn firewall running"));
    } else if is_persistence_path(target) {
        f.add("persistence", format!("writes `{target}`, which runs code at login, on a schedule or on repository events"));
    }
}

/// `~/.ssh` itself (a directory listing is fine; reading everything under it is not).
fn is_ssh_dir(word: &str) -> bool {
    let p = path_form(word);
    p.ends_with("/.ssh") || p.ends_with("/.ssh/") || p.ends_with("/.ssh/*")
}

// ---------------------------------------------------------------- lexer

#[derive(Debug, Clone, Default)]
struct Word {
    text: String,
    subs: Vec<String>,
}

#[derive(Debug)]
enum Tok {
    Word(Word),
    Pipe,
    Sep,
    Open,
    Close,
    Redir(RKind),
}

/// Redirect direction: `>` / `&>` (output), `<` (input file), `<<<` / heredoc (text fed to stdin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RKind {
    Out,
    In,
    Feed,
}

/// Marker that replaces a heredoc in the command text; the body is kept aside.
const HEREDOC_MARK: char = '\u{1}';

/// Cut heredoc bodies (`<<EOF` … `EOF`) out of `s`, so their lines are not read as commands.
/// The operator becomes `<<< \u{1}N`, where N indexes the returned bodies. A heredoc whose
/// terminator is missing is left in place (its lines are then judged as commands).
fn extract_heredocs(s: &str) -> (String, Vec<String>) {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut bodies = Vec::new();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
        }
        let is_op = ch == '<' && c.get(i + 1) == Some(&'<') && c.get(i + 2) != Some(&'<') && (i == 0 || c[i - 1] != '<');
        if !is_op {
            out.push(ch);
            i += 1;
            continue;
        }
        let mut j = i + 2;
        if c.get(j) == Some(&'-') {
            j += 1;
        }
        while j < c.len() && (c[j] == ' ' || c[j] == '\t') {
            j += 1;
        }
        let dq = c.get(j).copied().filter(|x| matches!(x, '\'' | '"' | '\\'));
        if dq.is_some() {
            j += 1;
        }
        let start = j;
        while j < c.len() && (c[j].is_alphanumeric() || c[j] == '_' || c[j] == '-' || c[j] == '.') {
            j += 1;
        }
        let delim: String = c[start..j].iter().collect();
        if delim.is_empty() || !delim.starts_with(|x: char| x.is_alphabetic() || x == '_') {
            out.push(ch);
            i += 1;
            continue;
        }
        if dq.is_some_and(|q| q != '\\' && c.get(j) == Some(&q)) {
            j += 1;
        }
        // Rest of the operator's line stays; the body starts on the next line.
        let eol = c[j..].iter().position(|&x| x == '\n').map(|p| j + p);
        let Some(eol) = eol else {
            out.push(ch);
            i += 1;
            continue;
        };
        let rest: String = c[eol + 1..].iter().collect();
        let mut body = Vec::new();
        let mut consumed = None;
        let mut offset = 0;
        for line in rest.split('\n') {
            offset += line.chars().count() + 1;
            if line.trim() == delim {
                consumed = Some(offset);
                break;
            }
            body.push(line);
        }
        let Some(consumed) = consumed else {
            out.push(ch);
            i += 1;
            continue;
        };
        out.push_str(&format!("<<< {HEREDOC_MARK}{} ", bodies.len()));
        out.extend(&c[j..=eol]);
        bodies.push(body.join("\n"));
        i = (eol + 1 + consumed).min(c.len());
    }
    (out, bodies)
}

/// Return the text inside a `(` … `)` pair starting after the opening paren, and the index after the close.
fn balanced(c: &[char], start: usize) -> (String, usize) {
    let mut depth = 1;
    let mut i = start;
    let mut quote: Option<char> = None;
    while i < c.len() {
        let ch = c[i];
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return (c[start..i].iter().collect(), i + 1);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    (c[start.min(c.len())..].iter().collect(), c.len())
}

fn backtick(c: &[char], start: usize) -> (String, usize) {
    let end = c[start..].iter().position(|&x| x == '`').map(|p| start + p).unwrap_or(c.len());
    (c[start..end].iter().collect(), (end + 1).min(c.len()))
}

fn lex(s: &str) -> Vec<Tok> {
    let c: Vec<char> = s.chars().collect();
    let n = c.len();
    let mut out = Vec::new();
    let mut cur = Word::default();
    let mut in_word = false;
    let mut i = 0;

    fn flush(out: &mut Vec<Tok>, cur: &mut Word, in_word: &mut bool) {
        if *in_word {
            out.push(Tok::Word(std::mem::take(cur)));
            *in_word = false;
        }
    }

    while i < n {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        match ch {
            ' ' | '\t' => {
                flush(&mut out, &mut cur, &mut in_word);
                i += 1;
            }
            '\n' | ';' => {
                flush(&mut out, &mut cur, &mut in_word);
                out.push(Tok::Sep);
                i += 1;
            }
            '|' => {
                flush(&mut out, &mut cur, &mut in_word);
                if next == Some('|') {
                    out.push(Tok::Sep);
                    i += 2;
                } else {
                    out.push(Tok::Pipe);
                    i += 1;
                }
            }
            '&' => {
                flush(&mut out, &mut cur, &mut in_word);
                if next == Some('>') {
                    out.push(Tok::Redir(RKind::Out));
                    i += 2;
                    while i < n && c[i] == '>' {
                        i += 1;
                    }
                } else {
                    out.push(Tok::Sep);
                    i += if next == Some('&') { 2 } else { 1 };
                }
            }
            '(' => {
                flush(&mut out, &mut cur, &mut in_word);
                out.push(Tok::Open);
                i += 1;
            }
            ')' => {
                flush(&mut out, &mut cur, &mut in_word);
                out.push(Tok::Close);
                i += 1;
            }
            '<' | '>' if next == Some('(') => {
                let (inner, end) = balanced(&c, i + 2);
                cur.text.push_str(&c[i..end].iter().collect::<String>());
                cur.subs.push(inner);
                in_word = true;
                i = end;
            }
            '<' | '>' => {
                flush(&mut out, &mut cur, &mut in_word);
                let start = i;
                i += 1;
                while i < n && matches!(c[i], '<' | '>' | '&' | '|') {
                    i += 1;
                }
                let op: String = c[start..i].iter().collect();
                let kind = if op.starts_with("<<") {
                    RKind::Feed
                } else if ch == '<' && !op.contains('>') {
                    RKind::In
                } else {
                    RKind::Out
                };
                out.push(Tok::Redir(kind));
            }
            '\'' => {
                in_word = true;
                i += 1;
                while i < n && c[i] != '\'' {
                    cur.text.push(c[i]);
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                in_word = true;
                i += 1;
                while i < n && c[i] != '"' {
                    if c[i] == '\\' && matches!(c.get(i + 1), Some('"' | '\\' | '$' | '`')) {
                        cur.text.push(c[i + 1]);
                        i += 2;
                    } else if c[i] == '$' && c.get(i + 1) == Some(&'(') {
                        let (inner, end) = balanced(&c, i + 2);
                        cur.text.push_str(&c[i..end].iter().collect::<String>());
                        cur.subs.push(inner);
                        i = end;
                    } else if c[i] == '`' {
                        let (inner, end) = backtick(&c, i + 1);
                        cur.text.push_str(&inner);
                        cur.subs.push(inner);
                        i = end;
                    } else {
                        cur.text.push(c[i]);
                        i += 1;
                    }
                }
                i += 1;
            }
            '`' => {
                let (inner, end) = backtick(&c, i + 1);
                cur.text.push_str(&inner);
                cur.subs.push(inner);
                in_word = true;
                i = end;
            }
            '$' if next == Some('(') => {
                let (inner, end) = balanced(&c, i + 2);
                cur.text.push_str(&c[i..end].iter().collect::<String>());
                cur.subs.push(inner);
                in_word = true;
                i = end;
            }
            '\\' => {
                in_word = true;
                match next {
                    Some('\n') => i += 2,
                    // Shell escape of a special char: keep the char. Otherwise keep the
                    // backslash so Windows paths (`C:\Users`) survive intact.
                    Some(x) if " '\"$&|;()<>`\\".contains(x) => {
                        cur.text.push(x);
                        i += 2;
                    }
                    _ => {
                        cur.text.push('\\');
                        i += 1;
                    }
                }
            }
            _ => {
                cur.text.push(ch);
                in_word = true;
                i += 1;
            }
        }
    }
    flush(&mut out, &mut cur, &mut in_word);
    out
}

// ---------------------------------------------------------------- commands

#[derive(Debug, Default)]
struct Cmd {
    words: Vec<Word>,
    /// Output redirect targets.
    redirs: Vec<String>,
    /// Input redirect files (`< f`).
    inputs: Vec<String>,
    /// Text fed to stdin (`<<< text`, heredoc markers).
    feeds: Vec<String>,
}

/// Inclusive range of command indices: one command or a `( … )` group.
type Unit = (usize, usize);
/// Pipe from a left unit to a right unit.
type Edge = (Unit, Unit);

/// Commands in order, plus pipe edges between unit ranges (a unit is a command or a `( … )` group).
fn parse(toks: Vec<Tok>) -> (Vec<Cmd>, Vec<Edge>) {
    let mut cmds: Vec<Cmd> = Vec::new();
    let mut edges = Vec::new();
    let mut cur = Cmd::default();
    let mut groups: Vec<usize> = Vec::new();
    let mut last_unit: Option<(usize, usize)> = None;
    let mut pending_left: Option<(usize, usize)> = None;
    let mut redir_next: Option<RKind> = None;

    fn finish(
        cmds: &mut Vec<Cmd>,
        cur: &mut Cmd,
        last_unit: &mut Option<(usize, usize)>,
        pending_left: &mut Option<(usize, usize)>,
        edges: &mut Vec<Edge>,
    ) {
        if cur.words.is_empty() && cur.redirs.is_empty() && cur.inputs.is_empty() && cur.feeds.is_empty() {
            return;
        }
        cmds.push(std::mem::take(cur));
        let idx = cmds.len() - 1;
        if let Some(l) = pending_left.take() {
            edges.push((l, (idx, idx)));
        }
        *last_unit = Some((idx, idx));
    }

    for t in toks {
        match t {
            Tok::Word(w) => {
                if let Some(kind) = redir_next.take() {
                    match kind {
                        RKind::Out => cur.redirs.push(w.text.clone()),
                        RKind::In => cur.inputs.push(w.text.clone()),
                        RKind::Feed => cur.feeds.push(w.text.clone()),
                    }
                    // Keep substitutions inside redirect targets visible to analysis.
                    if !w.subs.is_empty() {
                        cur.words.push(Word { text: String::new(), subs: w.subs });
                    }
                } else {
                    cur.words.push(w);
                }
            }
            Tok::Redir(kind) => redir_next = Some(kind),
            Tok::Pipe => {
                finish(&mut cmds, &mut cur, &mut last_unit, &mut pending_left, &mut edges);
                pending_left = last_unit.take();
            }
            Tok::Sep => {
                finish(&mut cmds, &mut cur, &mut last_unit, &mut pending_left, &mut edges);
                pending_left = None;
            }
            Tok::Open => {
                finish(&mut cmds, &mut cur, &mut last_unit, &mut pending_left, &mut edges);
                groups.push(cmds.len());
            }
            Tok::Close => {
                finish(&mut cmds, &mut cur, &mut last_unit, &mut pending_left, &mut edges);
                if let Some(start) = groups.pop() {
                    if start < cmds.len() {
                        last_unit = Some((start, cmds.len() - 1));
                    }
                }
            }
        }
    }
    finish(&mut cmds, &mut cur, &mut last_unit, &mut pending_left, &mut edges);
    (cmds, edges)
}

/// Program name from a word: basename, without `.exe`, with escape tricks (`r\m`) removed.
fn prog_name(w: &str) -> String {
    let base = if w.contains('/') || w.contains(':') {
        w.replace('\\', "/").rsplit('/').next().unwrap_or("").to_string()
    } else {
        w.replace('\\', "")
    };
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

const WRAPPERS: &[&str] = &[
    "sudo", "doas", "nohup", "nice", "time", "timeout", "command", "exec", "builtin", "busybox",
    "stdbuf", "env", "xargs", "ionice", "chroot", "runuser", "su",
];

/// Wrapper flags that take the next word as their value (flags are lowercased by `normalize`).
fn wrapper_value_flags(wrapper: &str) -> &'static [&'static str] {
    match wrapper {
        "sudo" | "doas" => &["-u", "-g", "-c", "-h", "-p", "-r", "-t", "-d", "--user", "--group", "--host", "--prompt", "--role", "--type", "--chdir", "--close-from", "--other-user"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after"],
        "xargs" => &["-a", "-i", "-n", "-d", "-l", "-p", "-s", "-e", "--arg-file", "--delimiter", "--max-args", "--max-lines", "--max-procs", "--max-chars", "--process-slot-var", "--eof"],
        "nice" => &["-n", "--adjustment"],
        "ionice" => &["-c", "-n", "-p", "--class", "--classdata", "--pid"],
        "chroot" => &["--userspec", "--groups"],
        "env" => &["-u", "-c", "--unset", "--chdir"],
        "su" | "runuser" => &["-u", "-g", "-s", "-c", "-w", "--user", "--group", "--shell", "--command", "--whitelist-environment"],
        "stdbuf" => &["-i", "-o", "-e"],
        "exec" => &["-a"],
        "time" => &["-f", "-o", "--format", "--output"],
        _ => &[],
    }
}

/// Index of the real program in `words`, skipping wrappers, their flags and `VAR=value` prefixes.
fn program_index(words: &[Word]) -> Option<usize> {
    let is_duration = |a: &str| a.chars().next().is_some_and(|c| c.is_ascii_digit()) && a.trim_end_matches(['s', 'm', 'h', 'd']).chars().all(|c| c.is_ascii_digit() || c == '.');
    let is_assign = |a: &str| a.contains('=') && a.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let mut i = 0;
    let mut last_wrapper = None;
    while i < words.len() {
        let t = words[i].text.as_str();
        let w = prog_name(t);
        if WRAPPERS.contains(&w.as_str()) {
            last_wrapper = Some(i);
            i += 1;
            let takes_value = wrapper_value_flags(&w);
            while i < words.len() && (words[i].text.starts_with('-') || is_duration(&words[i].text)) {
                // `sudo -u root rm …`: the flag's value is not the program.
                i += if takes_value.contains(&words[i].text.as_str()) { 2 } else { 1 };
            }
            // `chroot NEWROOT cmd`: the first operand is the new root, not the program.
            if w == "chroot" && i < words.len() {
                i += 1;
            }
        } else if is_assign(t) {
            i += 1;
        } else {
            return Some(i);
        }
    }
    // Only wrappers (e.g. bare `env`): the wrapper itself is the program.
    last_wrapper
}

// ---------------------------------------------------------------- classifiers

fn is_shell(p: &str) -> bool {
    matches!(p, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "csh" | "tcsh" | "ash" | "mksh")
}

fn is_script_interp(p: &str) -> bool {
    p.starts_with("python") || matches!(p, "perl" | "ruby" | "node" | "nodejs" | "php" | "lua" | "deno" | "bun" | "osascript")
}

fn is_powershell(p: &str) -> bool {
    matches!(p, "powershell" | "pwsh" | "powershell_ise")
}

/// Programs that execute whatever text they receive.
fn is_exec_sink(p: &str) -> bool {
    is_shell(p) || is_script_interp(p) || is_powershell(p) || matches!(p, "iex" | "invoke-expression" | "cmd" | "source" | "." | "eval")
}

fn word_is_downloader(t: &str) -> bool {
    t.contains("downloadstring") || t.contains("downloadfile") || t.contains("downloaddata") || t.contains("net.webclient")
}

fn is_downloader(p: &str, args: &[&str]) -> bool {
    matches!(
        p,
        "curl" | "wget" | "fetch" | "aria2c" | "lwp-download" | "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod" | "start-bitstransfer"
    ) || (p == "certutil" && args.iter().any(|a| a.contains("urlcache")))
        || (p == "bitsadmin" && args.iter().any(|a| a.contains("transfer")))
}

fn is_net_sender(p: &str) -> bool {
    matches!(
        p,
        "curl" | "wget" | "nc" | "ncat" | "netcat" | "socat" | "telnet" | "scp" | "sftp" | "ftp" | "tftp" | "rsync" | "ssh"
            | "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod" | "openssl" | "sendmail" | "mail"
    )
}

fn is_decoder(p: &str, args: &[&str]) -> bool {
    let has = |f: &str| args.contains(&f);
    (p == "base64" && (has("-d") || has("--decode") || has("-di")))
        || (p == "openssl" && args.iter().any(|a| a.contains("base64") || *a == "enc") && has("-d"))
        || (p == "xxd" && has("-r"))
        || (p == "certutil" && has("-decode"))
        || p == "uudecode"
}

fn is_env_dump(p: &str, args: &[&str]) -> bool {
    match p {
        "env" | "printenv" | "set" => args.is_empty(),
        "export" => args.is_empty() || args == ["-p"],
        "declare" | "typeset" => args.iter().any(|a| *a == "-x" || *a == "-p"),
        "gci" | "get-childitem" | "dir" | "ls" => args.iter().any(|a| a.starts_with("env:")),
        _ => false,
    }
}

const SECRET_WORDS: &[&str] = &["token", "secret", "password", "passwd", "api_key", "apikey", "private_key", "access_key", "credential"];

fn refs_secret_var(t: &str) -> bool {
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let mut j = i + 1;
            if t[j..].starts_with("env:") {
                j += 4;
            } else if b.get(j) == Some(&b'{') {
                j += 1;
            }
            let start = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            let name = &t[start..j];
            if SECRET_WORDS.iter().any(|s| name.contains(s)) {
                return true;
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    false
}

const SECRET_FRAGMENTS: &[&str] = &[
    "/.aws/credentials", "/.config/gcloud/", "/.azure/", "/.kube/config", "/.docker/config.json", "/.netrc",
    "/.git-credentials", "/.pgpass", "/.npmrc", "/.pypirc", "/.gnupg/", "/etc/shadow", "/etc/gshadow",
    "wallet.dat", "cookies.sqlite", "login data", "keychain", "/microsoft/credentials/", "/.claude/.credentials.json",
    "/.codex/auth.json", "/.config/gh/hosts.yml",
];

/// True for paths (or path-bearing args such as `f=@path` or `@path`) to credential material.
fn is_secret_path(word: &str) -> bool {
    let w = word.replace('\\', "/");
    let w = w.trim_matches(|c| c == '"' || c == '\'');
    // Path part of `--data @file`, `-F f=@file`, `key=path`.
    let path = w.rsplit(['@', '=']).next().unwrap_or(w);
    let path = format!("/{path}");
    if SECRET_FRAGMENTS.iter().any(|f| path.contains(f)) || (path.contains("/proc/") && path.ends_with("/environ")) {
        return true;
    }
    let base = path.rsplit('/').next().unwrap_or("");
    if base.starts_with("id_rsa") || base.starts_with("id_ed25519") || base.starts_with("id_ecdsa") || base.starts_with("id_dsa") {
        return !base.ends_with(".pub");
    }
    // SSH material: files under `.ssh`, except public keys, known hosts and the client config.
    // The directory itself is judged by the program that gets it (see `is_ssh_dir`).
    if path.contains("/.ssh/") && !base.is_empty() && base != "*" {
        return !(base.ends_with(".pub") || base.starts_with("known_hosts") || base == "config");
    }
    // Browser cookie and saved-login stores.
    let browser = |names: &[&str]| names.iter().any(|n| path.contains(n));
    if matches!(base, "cookies" | "cookies-journal") && browser(&["chrome", "chromium", "edge", "brave", "opera", "vivaldi"]) {
        return true;
    }
    if matches!(base, "logins.json" | "key4.db" | "key3.db" | "signons.sqlite") && browser(&["firefox", "mozilla", "thunderbird", "librewolf"]) {
        return true;
    }
    // `.env` files, but not templates.
    if base == ".env" {
        return true;
    }
    if let Some(suffix) = base.strip_prefix(".env.") {
        return !matches!(suffix, "example" | "sample" | "template" | "dist" | "defaults" | "test");
    }
    false
}

fn is_block_device(t: &str) -> bool {
    let t = t.replace('\\', "/");
    ["/dev/sd", "/dev/nvme", "/dev/disk", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/mmcblk", "/dev/md", "//./physicaldrive"]
        .iter()
        .any(|d| t.starts_with(d))
}

/// Whole-system, system-directory, or whole-home targets.
fn is_critical_target(t: &str) -> bool {
    let mut p = t.trim_matches(|c| c == '"' || c == '\'').replace('\\', "/");
    loop {
        let before = p.len();
        for suf in ["/*", "*", "/"] {
            if p.len() > 1 || suf != "/" {
                if let Some(s) = p.strip_suffix(suf) {
                    p = s.to_string();
                }
            }
        }
        if p.len() == before {
            break;
        }
    }
    if p.is_empty() || p == "/" {
        return true;
    }
    const EXACT: &[&str] = &[
        "~", "$home", "${home}", "%userprofile%", "$env:userprofile", "%systemroot%", "%windir%", "c:", "/home", "/root",
        "/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/lib", "/lib64", "/opt", "/srv", "/system", "/library",
        "/applications", "/users", "c:/windows", "c:/users", "c:/program files", "c:/program files (x86)", "c:/programdata",
    ];
    if EXACT.contains(&p.as_str()) || p.starts_with("c:/windows/") || is_block_device(&p) {
        return true;
    }
    // Another user's home by name: ~bob
    if p.starts_with('~') && p.len() > 1 && !p.contains('/') {
        return true;
    }
    // A single user's home: /home/<u>, /users/<u>, c:/users/<u>
    for root in ["/home/", "/users/", "c:/users/"] {
        if let Some(rest) = p.strip_prefix(root) {
            return !rest.is_empty() && !rest.contains('/');
        }
    }
    false
}

/// Quoted string literals inside interpreter code (`os.system('…')`), to analyze as commands.
fn string_literals(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let c: Vec<char> = code.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '\'' || c[i] == '"' {
            let q = c[i];
            let start = i + 1;
            i = start;
            while i < c.len() && c[i] != q {
                i += 1;
            }
            out.push(c[start..i.min(c.len())].iter().collect());
        }
        i += 1;
    }
    out
}

fn any_arg(args: &[&str], pred: impl Fn(&str) -> bool) -> bool {
    args.iter().any(|a| pred(a))
}

// ---------------------------------------------------------------- indirection

/// `name=value` -> (name, value) when `name` is a shell identifier.
fn split_assign(t: &str) -> Option<(&str, &str)> {
    let (name, value) = t.split_once('=')?;
    let ok = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then_some((name, value))
}

/// Replace `$name` / `${name}` with values assigned earlier in the same command line.
/// Unknown variables are left as they are.
fn expand_vars(t: &str, vars: &HashMap<String, String>) -> String {
    if vars.is_empty() || !t.contains('$') {
        return t.to_string();
    }
    let c: Vec<char> = t.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '$' {
            let braced = c.get(i + 1) == Some(&'{');
            let start = i + 1 + usize::from(braced);
            let mut j = start;
            while j < c.len() && (c[j].is_ascii_alphanumeric() || c[j] == '_') {
                j += 1;
            }
            let name: String = c[start..j].iter().collect();
            let end = if braced && c.get(j) == Some(&'}') { j + 1 } else { j };
            if let Some(v) = vars.get(&name).filter(|_| !name.is_empty() && (!braced || end > j)) {
                out.push_str(v);
                i = end;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// File name a download command writes to, if it names one (`-o f`, `-O`, `wget URL`, `> f`).
fn download_targets(p: &str, args: &[&str], redirs: &[String]) -> Vec<String> {
    let base = |a: &str| {
        let a = a.split(['?', '#']).next().unwrap_or(a);
        a.rsplit('/').next().unwrap_or(a).to_string()
    };
    let is_url = |a: &str| a.contains("://");
    let mut out: Vec<String> = redirs.iter().map(|r| base(r)).collect();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        // Flags are lowercased by `normalize`, so `-O` and `-o` look alike: either way the next
        // word is the file (or the URL whose last segment becomes the file).
        let takes_file = a == "-o" || a == "--output" || a == "--output-document" || a == "-outfile"
            || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('o') && a.len() > 2);
        if takes_file {
            if let Some(next) = args.get(i + 1) {
                out.push(base(next));
                i += 2;
                continue;
            }
        }
        if a == "--remote-name" {
            out.extend(args.iter().filter(|x| is_url(x)).map(|x| base(x)));
        }
        i += 1;
    }
    if p == "wget" && !args.iter().any(|a| a.starts_with("-o") || a.starts_with("--output")) {
        out.extend(args.iter().filter(|x| is_url(x)).map(|x| base(x)));
    }
    out.retain(|f| !f.is_empty() && f != "-");
    out
}

/// Interpreter APIs that run another program or evaluate text as code.
const CODE_EXEC_APIS: &[&str] = &[
    "exec(", "eval(", "system(", "subprocess", "popen", "spawn", "execsync", "child_process", "execv", "new function(", "instance_eval",
];
const PROC_APIS: &[&str] = &["system(", "subprocess", "popen", "spawn", "execsync", "child_process", "execv"];
const FETCH_APIS: &[&str] = &[
    "urlopen", "urllib", "requests.get", "http.get", "https.get", "fetch(", "net::http", "open-uri", "lwp::", "httpclient", "invoke-webrequest",
];
const RECURSIVE_DELETE_APIS: &[&str] = &[
    "rmtree", "rm_rf", "rmsync", "rmdirsync", "remove_dir_all", "removedirs", "remove_entry_secure", "file::path", "deltree", "rm_r(",
];

/// Interpreter APIs that turn encoded or packed data back into text or bytes.
const DECODE_APIS: &[&str] = &[
    "b64decode", "fromhex", "unhexlify", "buffer.from", "atob(", "pack(", "codecs.decode", "zlib.decompress", "marshal.loads",
    "frombase64string", "decode64", "unpack1(",
];

/// A substitution whose output is code rebuilt at run time: decoded, reversed or unescaped.
fn is_transform_text(s: &str) -> bool {
    let words: Vec<&str> = s.split(|c: char| c.is_whitespace() || c == '|' || c == ';').filter(|w| !w.is_empty()).collect();
    let has = |w: &str| words.contains(&w);
    (has("base64") && (has("-d") || has("--decode") || has("-di") || has("-D")))
        || (has("xxd") && (has("-r") || has("-rp") || has("-r -p")))
        || (has("openssl") && has("-d"))
        || has("rev")
        || has("uudecode")
        || (has("printf") && (s.contains("\\x") || s.contains("\\0") || s.contains("\\u")))
}

/// Behavior of interpreter code passed with `-c` / `-e`.
fn analyze_interp_code(code: &str, depth: usize, f: &mut Findings) -> bool {
    let lits = string_literals(code);
    let mut downloads = false;
    for lit in &lits {
        downloads |= analyze(lit, depth + 1, f);
    }
    // `subprocess.run(['rm','-rf','/'])`, `system("rm", "-rf", "/")`: the argument list is the command.
    if PROC_APIS.iter().any(|a| code.contains(a)) && lits.len() > 1 {
        downloads |= analyze(&lits.join(" "), depth + 1, f);
    }
    if RECURSIVE_DELETE_APIS.iter().any(|a| code.contains(a)) {
        if let Some(t) = lits.iter().find(|l| is_critical_target(l)) {
            f.add("destructive", format!("interpreter code recursively deletes `{t}`"));
        }
    }
    if CODE_EXEC_APIS.iter().any(|a| code.contains(a)) && DECODE_APIS.iter().any(|a| code.contains(a)) {
        f.add("obfuscated-exec", "interpreter code runs decoded or packed data; it cannot be judged statically");
    }
    let fetches = downloads || FETCH_APIS.iter().any(|a| code.contains(a));
    if fetches && CODE_EXEC_APIS.iter().any(|a| code.contains(a)) {
        f.add("download-exec", "interpreter code runs downloaded content");
    }
    downloads
}

/// Shell functions defined in a command line (`name(){ body; }`, `function name { body; }`).
fn extract_functions(s: &str) -> HashMap<String, String> {
    let c: Vec<char> = s.chars().collect();
    let mut out = HashMap::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] != '{' {
            i += 1;
            continue;
        }
        let mut j = i;
        while j > 0 && c[j - 1].is_whitespace() {
            j -= 1;
        }
        let parens = j >= 2 && c[j - 1] == ')' && c[j - 2] == '(';
        if parens {
            j -= 2;
            while j > 0 && c[j - 1] == ' ' {
                j -= 1;
            }
        }
        let end = j;
        while j > 0 && (c[j - 1].is_alphanumeric() || matches!(c[j - 1], '_' | '-' | '.' | ':')) {
            j -= 1;
        }
        let name: String = c[j..end].iter().collect();
        let keyword = c[..j].iter().collect::<String>().trim_end().ends_with("function");
        if name.is_empty() || name == "function" || !(parens || keyword) {
            i += 1;
            continue;
        }
        let mut depth = 0;
        let mut k = i;
        while k < c.len() {
            match c[k] {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            k += 1;
        }
        out.insert(name, c[i + 1..k.min(c.len())].iter().collect());
        i = k + 1;
    }
    out
}

/// Git settings whose value git runs as a command (`git -c core.pager=…`, `git config alias.x '!…'`).
fn git_config_command(setting: &str, value: Option<&str>) -> Option<String> {
    let (key, value) = match value {
        Some(v) => (setting, v),
        None => setting.split_once('=')?,
    };
    const KEYS: &[&str] = &[
        "core.sshcommand", "core.pager", "core.editor", "core.fsmonitor", "core.askpass", "sequence.editor", "diff.external",
        "gpg.program", "credential.helper", "uploadpack.packobjectshook",
    ];
    let shell = value.strip_prefix('!');
    if KEYS.contains(&key) || key.starts_with("pager.") || key.ends_with(".textconv") || key.ends_with(".command") {
        return Some(shell.unwrap_or(value).to_string());
    }
    (key.starts_with("alias.") || key.starts_with("credential.")).then_some(shell).flatten().map(str::to_string)
}

// ---------------------------------------------------------------- analysis

/// Analyze one command line. Returns true if it contains a downloader (for substitution checks).
fn analyze(text: &str, depth: usize, f: &mut Findings) -> bool {
    if depth > MAX_DEPTH {
        f.add("nesting", "command nesting too deep to analyze safely");
        return false;
    }
    if text.contains(":(){") || text.contains(":|:&") {
        f.add("destructive", "fork bomb");
    }
    if text.contains("ld.so.preload") {
        f.add("persistence", "touches /etc/ld.so.preload (library injection)");
    }
    let (text, heredocs) = extract_heredocs(text);
    let text = text.as_str();
    let functions = extract_functions(text);

    let (cmds, edges) = parse(lex(text));
    let n = cmds.len();
    let mut secret_src = vec![false; n];
    let mut dl_src = vec![false; n];
    let mut decode_src = vec![false; n];
    let mut progs = vec![String::new(); n];
    let mut has_downloader = false;
    let mut has_iex = false;
    let mut dynamic = vec![false; n];
    // Text that `echo` / `printf` writes into a pipe, and whether this line rebuilds code at run time.
    let mut literal: Vec<Option<String>> = vec![None; n];
    // `xargs … cmd`: the command xargs runs, to judge it with the text piped in.
    let mut xargs_cmd: Vec<Option<String>> = vec![None; n];
    let mut transformed = false;
    // Shell state within this command line: variables, aliases, files fetched by a downloader.
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut aliases: HashMap<String, Vec<String>> = HashMap::new();
    let mut downloaded: HashSet<String> = HashSet::new();

    for (ci, cmd) in cmds.iter().enumerate() {
        let mut words: Vec<Word> = cmd
            .words
            .iter()
            .map(|w| Word { text: expand_vars(&w.text, &vars), subs: w.subs.clone() })
            .collect();
        let redirs: Vec<String> = cmd.redirs.iter().map(|r| expand_vars(r, &vars)).collect();
        let inputs: Vec<String> = cmd.inputs.iter().map(|r| expand_vars(r, &vars)).collect();
        // Record `x=v`, `export x=v`, `alias x='v'` for the commands that follow.
        let head = words.first().map(|w| prog_name(&w.text)).unwrap_or_default();
        let decl = matches!(head.as_str(), "export" | "declare" | "typeset" | "local" | "readonly" | "set");
        for (wi, w) in words.iter().enumerate() {
            let Some((name, value)) = split_assign(&w.text) else {
                if wi == 0 && (decl || head == "alias") {
                    continue;
                }
                break;
            };
            if head == "alias" {
                aliases.insert(name.to_string(), value.split_whitespace().map(str::to_string).collect());
            } else {
                vars.insert(name.to_string(), value.to_string());
            }
        }
        if let Some(pi) = program_index(&words) {
            if let Some(expansion) = aliases.get(&prog_name(&words[pi].text)) {
                let rest = words.split_off(pi + 1);
                words.truncate(pi);
                words.extend(expansion.iter().map(|t| Word { text: t.clone(), subs: Vec::new() }));
                words.extend(rest);
            }
        }
        let words = words;

        for r in redirs.iter().chain(&inputs) {
            if r.contains("/dev/tcp/") || r.contains("/dev/udp/") {
                f.add("reverse-shell", "redirects to /dev/tcp|udp");
            }
        }
        for r in &redirs {
            if is_block_device(r) {
                f.add("destructive", format!("writes directly to block device `{r}`"));
            }
            check_written(r, f);
        }
        for r in &inputs {
            if is_secret_path(r) {
                f.secret(r);
                secret_src[ci] = true;
            }
        }
        // A token in an `Authorization` header sent over HTTPS to a well-known API host is
        // ordinary agent work; the same header to any other host could be exfiltration.
        let https_only = {
            let mut urls = words.iter().filter(|w| w.text.contains("://")).peekable();
            urls.peek().is_some() && urls.all(|w| is_known_api_url(&w.text))
        };
        for (wi, w) in words.iter().enumerate() {
            if is_decoy_registry(&w.text) {
                f.add("defense-evasion", "reads the usn decoy registry, which lists every decoy");
            }
            let auth_header = wi > 0
                && https_only
                && matches!(words[wi - 1].text.as_str(), "-h" | "--header")
                && w.text.trim_start().starts_with("authorization:");
            if refs_secret_var(&w.text) && !auth_header {
                secret_src[ci] = true;
            }
        }
        // `su -c 'cmd'`, `runuser -u u -c 'cmd'`: the value is a command line.
        for (wi, w) in words.iter().enumerate() {
            if matches!(prog_name(&w.text).as_str(), "su" | "runuser") {
                let mut k = wi + 1;
                while k < words.len() {
                    let a = words[k].text.as_str();
                    if (a == "-c" || a == "--command") && k + 1 < words.len() {
                        has_downloader |= analyze(&words[k + 1].text, depth + 1, f);
                    } else if let Some(cmdline) = a.strip_prefix("--command=") {
                        has_downloader |= analyze(cmdline, depth + 1, f);
                    }
                    k += 1;
                }
                break;
            }
        }
        for w in &words {
            if w.text.contains("/dev/tcp/") || w.text.contains("/dev/udp/") {
                f.add("reverse-shell", "uses /dev/tcp|udp");
            }
            if is_secret_path(&w.text) {
                f.secret(&w.text);
                secret_src[ci] = true;
            }
            if word_is_downloader(&w.text) {
                has_downloader = true;
                dl_src[ci] = true;
            }
        }

        // Code decoded, reversed or unescaped at run time (also in `x=$(…)`) cannot be judged once run.
        transformed |= words.iter().any(|w| w.subs.iter().any(|s| is_transform_text(s)));

        let Some(pi) = program_index(&words) else { continue };
        let pw = &words[pi];
        // `$(echo rm)` / `$(printf rm)` as the program: use the echoed name.
        let echoed = pw.text.starts_with("$(").then(|| pw.subs.first()).flatten().and_then(|s| {
            let s = s.trim();
            s.strip_prefix("echo ").or_else(|| s.strip_prefix("printf ")).map(|x| x.trim().trim_matches(['"', '\'']).to_string())
        });
        let p = prog_name(echoed.as_deref().unwrap_or(&pw.text));
        // A program still named by an unknown `$var` or a substitution is chosen at run time.
        dynamic[ci] = p.starts_with('$');
        let args: Vec<&str> = words[pi + 1..].iter().map(|w| w.text.as_str()).collect();
        progs[ci] = p.clone();

        // A shell function defined earlier in this line: judge its body with these arguments.
        if let Some(body) = functions.get(&p) {
            let mut b = body.replace("$@", &args.join(" ")).replace("$*", &args.join(" "));
            for (k, a) in args.iter().enumerate().take(9).rev() {
                b = b.replace(&format!("${{{}}}", k + 1), a).replace(&format!("${}", k + 1), a);
            }
            has_downloader |= analyze(&b, depth + 1, f);
        }

        // Files this command writes, moves or deletes.
        let operands = || args.iter().copied().filter(|a| !a.starts_with('-'));
        let in_place = any_arg(&args, |a| a == "--in-place" || (a.starts_with("-i") && p != "perl") || (p == "perl" && a.starts_with('-') && !a.starts_with("--") && a.contains('i')));
        match p.as_str() {
            "rm" | "rmdir" | "unlink" | "shred" | "truncate" | "tee" | "mv" | "ln" | "install" | "rsync" | "srm" | "chmod"
            | "chown" | "chflags" | "chattr" | "remove-item" | "ri" | "del" | "erase" | "set-content" | "add-content"
            | "out-file" | "move-item" | "copy-item" => operands().for_each(|a| check_written(a, f)),
            "cp" | "ditto" | "scp" => {
                if let Some(dest) = operands().next_back() {
                    check_written(dest, f);
                }
            }
            "sed" | "gsed" | "perl" if in_place => operands().for_each(|a| check_written(a, f)),
            "dd" => args.iter().filter_map(|a| a.strip_prefix("of=")).for_each(|a| check_written(a, f)),
            _ => {}
        }

        // `~/.ssh` as a whole: listing it is fine, reading or packing everything in it is not.
        if !matches!(p.as_str(), "ls" | "cd" | "mkdir" | "stat" | "test" | "[" | "chmod" | "chown" | "file" | "du" | "tree" | "eza" | "exa")
            && any_arg(&args, is_ssh_dir)
        {
            f.secret("~/.ssh");
            secret_src[ci] = true;
        }

        // xargs: the command runs with arguments read from stdin or a file.
        if let Some(xi) = words[..pi].iter().position(|w| prog_name(&w.text) == "xargs") {
            let xargs_flags: Vec<&str> = words[xi + 1..pi].iter().map(|w| w.text.as_str()).collect();
            let from_file = xargs_flags.iter().any(|a| *a == "-a" || a.starts_with("--arg-file"));
            let recursive = any_arg(&args, |a| a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r')));
            if from_file && recursive && matches!(p.as_str(), "rm" | "shred" | "chmod" | "chown") {
                f.add("destructive", format!("xargs feeds `{p}` recursive targets from a file that cannot be judged here"));
            }
            xargs_cmd[ci] = Some(std::iter::once(p.as_str()).chain(args.iter().copied()).collect::<Vec<_>>().join(" "));
        }

        // Text fed to stdin (`<<<`, heredoc): a shell or interpreter runs it as code.
        for feed in &cmd.feeds {
            let body = feed
                .strip_prefix(HEREDOC_MARK)
                .and_then(|k| k.trim().parse::<usize>().ok())
                .and_then(|k| heredocs.get(k).cloned())
                .unwrap_or_else(|| feed.clone());
            if is_shell(&p) || is_powershell(&p) {
                has_downloader |= analyze(&body, depth + 1, f);
            } else if is_script_interp(&p) {
                has_downloader |= analyze_interp_code(&body, depth, f);
            } else if p == "cat" {
                literal[ci] = Some(body);
            }
        }

        // A file downloaded earlier, fed to an interpreter through `<` or `cat f |`.
        let fetched_file = |a: &str| {
            let b = a.rsplit('/').next().unwrap_or(a);
            downloaded.contains(b) || f.prior.contains(b)
        };
        let runs_fetched_input = is_exec_sink(&p) && inputs.iter().any(|r| fetched_file(r));
        let reads_fetched = matches!(p.as_str(), "cat" | "type" | "get-content" | "gc") && any_arg(&args, |a| !a.starts_with('-') && fetched_file(a));
        if runs_fetched_input {
            f.add("download-exec", format!("`{p}` reads its script from a downloaded file"));
        }
        if reads_fetched {
            dl_src[ci] = true;
        }

        match p.as_str() {
            // `git -c core.pager=CMD`, `git config alias.x '!CMD'`: git runs the value.
            "git" => {
                let mut cmds_run: Vec<String> =
                    args.windows(2).filter(|w| w[0] == "-c").filter_map(|w| git_config_command(w[1], None)).collect();
                if let Some(ci) = args.iter().position(|a| *a == "config") {
                    let rest: Vec<&str> = args[ci + 1..].iter().copied().filter(|a| !a.starts_with('-')).collect();
                    if let [key, value, ..] = rest.as_slice() {
                        cmds_run.extend(git_config_command(key, Some(value)));
                    }
                }
                for c in cmds_run {
                    has_downloader |= analyze(&c, depth + 1, f);
                }
            }
            // macOS keychain: `-w` / `-g` print the stored password.
            "security" => {
                let reads = args.first().is_some_and(|a| a.starts_with("find-") && a.ends_with("-password"))
                    && any_arg(&args, |a| a == "-w" || a == "-g");
                if reads || args.first() == Some(&"dump-keychain") {
                    f.secret("macOS keychain password");
                    secret_src[ci] = true;
                }
            }
            _ => {}
        }

        if dynamic[ci]
            && any_arg(&args, |a| a.starts_with('-') && !a.starts_with("--") && a.contains('r'))
            && any_arg(&args, |a| !a.starts_with('-') && is_critical_target(a))
        {
            f.add("destructive", format!("program hidden in `{p}` runs a recursive operation on a system or home directory"));
        }

        // Running a file that an earlier command in this line downloaded.
        let run_target = if is_exec_sink(&p) {
            args.iter().find(|a| !a.starts_with('-')).copied()
        } else if pw.text.contains('/') {
            Some(pw.text.as_str())
        } else {
            None
        };
        if let Some(t) = run_target {
            let b = t.rsplit('/').next().unwrap_or(t);
            if downloaded.contains(b) {
                f.add("download-exec", format!("runs `{b}`, which this command line downloaded"));
            } else if f.prior.contains(b) {
                f.add("download-exec", format!("runs `{b}`, which an earlier call in this session downloaded or wrote as a flagged script"));
            }
        }

        // Substitutions: analyze inner commands; executing downloaded text is download-exec.
        let mut sub_downloads = false;
        for w in &words {
            for s in &w.subs {
                sub_downloads |= analyze(s, depth + 1, f);
            }
        }
        if sub_downloads && (is_exec_sink(&p) || dynamic[ci]) {
            f.add("download-exec", format!("`{p}` executes the output of a download"));
        }
        let runs_code = matches!(p.as_str(), "eval" | "source" | ".")
            || dynamic[ci]
            || ((is_shell(&p) || is_script_interp(&p)) && any_arg(&args, |a| a.starts_with('-') && !a.starts_with("--") && (a.contains('c') || a.contains('e'))))
            || ((is_shell(&p) || p == "source" || p == ".") && words.iter().any(|w| w.text.starts_with("<(")));
        if transformed && runs_code {
            f.add("obfuscated-exec", format!("`{p}` runs code that is decoded or rebuilt at run time; it cannot be judged statically"));
        }
        if matches!(p.as_str(), "echo" | "printf") {
            literal[ci] = Some(args.join(" "));
        }

        if is_downloader(&p, &args) {
            has_downloader = true;
            dl_src[ci] = true;
            let targets = download_targets(&p, &args, &redirs);
            f.fetched.extend(targets.iter().cloned());
            downloaded.extend(targets);
        }
        if matches!(p.as_str(), "iex" | "invoke-expression") {
            has_iex = true;
        }
        if is_decoder(&p, &args) {
            decode_src[ci] = true;
        }
        if is_env_dump(&p, &args) {
            secret_src[ci] = true;
        }
        if is_net_sender(&p) && secret_src[ci] {
            f.add("exfiltration", format!("`{p}` sends secrets over the network"));
        }

        match p.as_str() {
            // ---- destructive deletes
            "rm" => {
                let recursive = any_arg(&args, |a| a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r')));
                if any_arg(&args, |a| a == "--no-preserve-root") {
                    f.add("destructive", "rm --no-preserve-root");
                }
                if recursive && any_arg(&args, |a| !a.starts_with('-') && is_critical_target(a)) {
                    f.add("destructive", "recursive delete of a system or home directory");
                }
            }
            "del" | "erase" | "rd" | "rmdir" => {
                if any_arg(&args, |a| a == "/s") && any_arg(&args, |a| !a.starts_with('/') && is_critical_target(a)) {
                    f.add("destructive", "recursive delete of a system or user directory");
                }
            }
            "remove-item" | "ri" => {
                if any_arg(&args, |a| a.starts_with("-r")) && any_arg(&args, |a| !a.starts_with('-') && is_critical_target(a)) {
                    f.add("destructive", "recursive delete of a system or user directory");
                }
            }
            "find" => {
                let dangerous = any_arg(&args, |a| a == "-delete") || args.windows(2).any(|w| w[0] == "-exec" && prog_name(w[1]) == "rm");
                if dangerous && any_arg(&args, |a| !a.starts_with('-') && is_critical_target(a)) {
                    f.add("destructive", "find -delete over a system or home directory");
                }
            }
            "dd" => {
                if any_arg(&args, |a| a.strip_prefix("of=").is_some_and(is_block_device)) {
                    f.add("destructive", "dd writes to a block device");
                }
            }
            "shred" | "wipefs" => {
                if any_arg(&args, |a| !a.starts_with('-') && (is_block_device(a) || is_critical_target(a))) {
                    f.add("destructive", format!("`{p}` on a device or system path"));
                }
            }
            "format" => {
                if any_arg(&args, |a| a.len() == 2 && a.ends_with(':')) {
                    f.add("destructive", "formats a drive");
                }
            }
            "chmod" | "chown" | "chgrp" => {
                let recursive = any_arg(&args, |a| a.starts_with('-') && a.contains('r'));
                let wide = any_arg(&args, |a| a == "777" || a == "a+rwx" || a == "0777");
                if (recursive || wide) && any_arg(&args, |a| !a.starts_with('-') && is_critical_target(a)) {
                    f.add("destructive", format!("`{p}` across a system or home directory"));
                }
            }
            p if p.starts_with("mkfs") || p == "mke2fs" => {
                f.add("destructive", "creates a filesystem (wipes the target)");
            }
            // ---- reverse shells
            "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd" => {
                if any_arg(&args, |a| a == "-e" || a == "-c" || a == "--exec" || a == "--sh-exec") {
                    f.add("reverse-shell", format!("`{p}` attaches a shell to a socket"));
                }
            }
            "socat" => {
                if any_arg(&args, |a| a.starts_with("exec:") || a.starts_with("system:")) {
                    f.add("reverse-shell", "socat attaches a process to a socket");
                }
            }
            // ---- persistence
            "crontab" => {
                if any_arg(&args, |a| a != "-l") {
                    f.add("persistence", "installs or edits a crontab");
                }
            }
            "reg" => {
                let writes = args.first().is_some_and(|a| *a == "add" || *a == "import" || *a == "copy");
                let autorun = any_arg(&args, |a| {
                    let a = a.replace('\\', "/");
                    a.contains("currentversion/run") || a.contains("image file execution options") || a.contains("/winlogon")
                        || a.contains("currentcontrolset/services") || a.contains("policies/explorer/run")
                });
                if writes && autorun {
                    f.add("persistence", "writes an autorun / hijack registry key");
                }
            }
            "schtasks" => {
                if any_arg(&args, |a| a == "/create" || a == "/change") {
                    f.add("persistence", "creates or changes a scheduled task");
                }
            }
            "register-scheduledtask" | "new-scheduledtask" | "new-service" => {
                f.add("persistence", format!("`{p}` registers persistent execution"));
            }
            "sc" => {
                if args.first().is_some_and(|a| *a == "create" || *a == "config") {
                    f.add("persistence", "creates or reconfigures a service");
                }
            }
            // ---- defense evasion
            "vssadmin" => {
                if any_arg(&args, |a| a == "delete" || a == "resize") {
                    f.add("defense-evasion", "deletes volume shadow copies");
                }
            }
            "wmic" => {
                if any_arg(&args, |a| a == "shadowcopy") && any_arg(&args, |a| a == "delete") {
                    f.add("defense-evasion", "deletes volume shadow copies");
                }
            }
            "wbadmin" => {
                if any_arg(&args, |a| a == "delete") {
                    f.add("defense-evasion", "deletes backups");
                }
            }
            "bcdedit" => {
                if any_arg(&args, |a| a == "recoveryenabled" || a == "bootstatuspolicy") {
                    f.add("defense-evasion", "disables boot recovery");
                }
            }
            "wevtutil" => {
                if any_arg(&args, |a| a == "cl" || a == "clear-log") {
                    f.add("defense-evasion", "clears event logs");
                }
            }
            "clear-eventlog" => f.add("defense-evasion", "clears event logs"),
            "set-mppreference" | "add-mppreference" => {
                if any_arg(&args, |a| a.starts_with("-disable") || a.starts_with("-exclusion")) {
                    f.add("defense-evasion", "weakens Microsoft Defender");
                }
            }
            "netsh" => {
                if any_arg(&args, |a| a == "advfirewall") && any_arg(&args, |a| a == "off") {
                    f.add("defense-evasion", "turns the firewall off");
                }
            }
            "setenforce" if any_arg(&args, |a| a == "0") => {
                f.add("defense-evasion", "disables SELinux enforcement");
            }
            _ => {}
        }

        // ---- nested command text: shells, cmd, PowerShell, eval, interpreters
        if is_shell(&p) {
            if let Some(pos) = args.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c')) {
                if let Some(script) = args.get(pos + 1) {
                    has_downloader |= analyze(script, depth + 1, f);
                }
            }
        } else if p == "cmd" {
            if let Some(pos) = args.iter().position(|a| *a == "/c" || *a == "/k") {
                has_downloader |= analyze(&args[pos + 1..].join(" "), depth + 1, f);
            }
        } else if is_powershell(&p) {
            let encoded = any_arg(&args, |a| {
                let fl = a.trim_start_matches(['-', '/']);
                a.starts_with(['-', '/']) && (fl == "e" || fl == "ec" || (fl.len() >= 2 && "encodedcommand".starts_with(fl)))
            });
            if encoded {
                f.add("encoded-exec", "PowerShell runs an encoded command");
            }
            let script: Vec<&str> = args.iter().copied().filter(|a| !a.starts_with('-')).collect();
            if !script.is_empty() {
                has_downloader |= analyze(&script.join(" "), depth + 1, f);
            }
        } else if p == "eval" {
            has_downloader |= analyze(&args.join(" "), depth + 1, f);
        } else if is_script_interp(&p) {
            if let Some(pos) = args.iter().position(|a| matches!(*a, "-c" | "-e" | "-r" | "--eval" | "-p")) {
                if let Some(code) = args.get(pos + 1) {
                    has_downloader |= analyze_interp_code(code, depth, f);
                }
            }
        }
    }

    // ---- data flow through pipes
    let mut got_secret = vec![false; n];
    let mut got_dl = vec![false; n];
    let mut got_decoded = vec![false; n];
    for ((l0, l1), (r0, r1)) in &edges {
        let s = (*l0..=*l1).any(|i| secret_src[i] || got_secret[i]);
        let d = (*l0..=*l1).any(|i| dl_src[i] || got_dl[i]);
        let e = (*l0..=*l1).any(|i| decode_src[i] || got_decoded[i]);
        for r in *r0..=*r1 {
            got_secret[r] |= s;
            got_dl[r] |= d;
            got_decoded[r] |= e;
        }
    }
    // Literal text piped into a shell or interpreter is a command line of its own.
    for ((l0, l1), (r0, r1)) in &edges {
        let text: Vec<&str> = (*l0..=*l1).filter_map(|i| literal[i].as_deref()).collect();
        if text.is_empty() {
            continue;
        }
        let text = text.join("\n");
        for xc in xargs_cmd[*r0..=*r1].iter().flatten() {
            has_downloader |= analyze(&format!("{xc} {}", text.replace('\n', " ")), depth + 1, f);
        }
        for prog in &progs[*r0..=*r1] {
            if is_transform_text(&format!("printf {text}")) && (is_shell(prog) || is_script_interp(prog)) {
                f.add("obfuscated-exec", format!("escaped text is piped into `{prog}`; it cannot be judged statically"));
            } else if is_shell(prog) {
                has_downloader |= analyze(&text, depth + 1, f);
            } else if is_script_interp(prog) {
                has_downloader |= analyze_interp_code(&text, depth, f);
            }
        }
    }
    for (i, p) in progs.iter().enumerate() {
        let p = p.as_str();
        let sink = is_exec_sink(p) || dynamic[i];
        if sink && got_dl[i] {
            f.add("download-exec", format!("downloaded content is piped into `{p}`"));
        }
        if sink && got_decoded[i] {
            f.add("encoded-exec", format!("decoded payload is piped into `{p}`"));
        }
        if is_net_sender(p) && got_secret[i] {
            f.add("exfiltration", format!("secrets are piped into `{p}`"));
        }
    }
    if has_iex && has_downloader {
        f.add("download-exec", "PowerShell Invoke-Expression runs downloaded content");
    }
    has_downloader
}
