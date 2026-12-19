//! AI Agent & MCP Action Firewall (v2).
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
//! Default-allow for anything not matched. No external dependencies, bounded
//! input size and recursion depth, linear in input length per level.

use crate::AgentActionVerdict;

const MAX_INPUT: usize = 64 * 1024;
const MAX_DEPTH: usize = 4;

#[derive(Default)]
struct Findings {
    items: Vec<(&'static str, String)>,
    cloak: bool,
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
    let mut f = Findings::default();
    if action.len() > MAX_INPUT {
        f.add("oversized", format!("action is {} bytes; too large to analyze safely", action.len()));
    } else {
        let norm = normalize(action);
        if is_secret_path(norm.trim()) {
            f.secret(norm.trim());
        }
        analyze(&norm, 0, &mut f);
    }
    let reasons: Vec<String> = f
        .items
        .iter()
        .map(|(c, d)| format!("Tool `{tool}` [{c}] {d}"))
        .collect();
    AgentActionVerdict {
        allowed: reasons.is_empty(),
        require_human_approval: !reasons.is_empty(),
        cloak_with_hwn_decoy: f.cloak,
        reasons,
    }
}

fn normalize(s: &str) -> String {
    s.to_lowercase()
        .replace("${ifs}", " ")
        .replace("$ifs", " ")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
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
    Redir,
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
                    out.push(Tok::Redir);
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
                i += 1;
                while i < n && matches!(c[i], '<' | '>' | '&' | '|') {
                    i += 1;
                }
                out.push(Tok::Redir);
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
    redirs: Vec<String>,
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
    let mut redir_next = false;

    fn finish(
        cmds: &mut Vec<Cmd>,
        cur: &mut Cmd,
        last_unit: &mut Option<(usize, usize)>,
        pending_left: &mut Option<(usize, usize)>,
        edges: &mut Vec<Edge>,
    ) {
        if cur.words.is_empty() && cur.redirs.is_empty() {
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
                if redir_next {
                    cur.redirs.push(w.text.clone());
                    // Keep substitutions inside redirect targets visible to analysis.
                    if !w.subs.is_empty() {
                        cur.words.push(Word { text: String::new(), subs: w.subs });
                    }
                    redir_next = false;
                } else {
                    cur.words.push(w);
                }
            }
            Tok::Redir => redir_next = true,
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

/// Index of the real program in `words`, skipping wrappers, their flags and `VAR=value` prefixes.
fn program_index(words: &[Word]) -> Option<usize> {
    let is_duration = |a: &str| a.chars().next().is_some_and(|c| c.is_ascii_digit()) && a.trim_end_matches(['s', 'm', 'h', 'd']).chars().all(|c| c.is_ascii_digit() || c == '.');
    let is_assign = |a: &str| a.contains('=') && a.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let mut i = 0;
    let mut last_wrapper = None;
    while i < words.len() {
        let t = words[i].text.as_str();
        if WRAPPERS.contains(&prog_name(t).as_str()) {
            last_wrapper = Some(i);
            i += 1;
            while i < words.len() && (words[i].text.starts_with('-') || is_duration(&words[i].text)) {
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
    "wallet.dat", "cookies.sqlite", "login data", "keychain", "/microsoft/credentials/",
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
    // SSH material: any `.ssh` path component, or private key file names.
    if path.contains("/.ssh/") || path.ends_with("/.ssh") {
        return true;
    }
    let base = path.rsplit('/').next().unwrap_or("");
    if base.starts_with("id_rsa") || base.starts_with("id_ed25519") || base.starts_with("id_ecdsa") || base.starts_with("id_dsa") {
        return !base.ends_with(".pub");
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

    let (cmds, edges) = parse(lex(text));
    let n = cmds.len();
    let mut secret_src = vec![false; n];
    let mut dl_src = vec![false; n];
    let mut decode_src = vec![false; n];
    let mut progs = vec![String::new(); n];
    let mut has_downloader = false;
    let mut has_iex = false;

    for (ci, cmd) in cmds.iter().enumerate() {
        for r in &cmd.redirs {
            if r.contains("/dev/tcp/") || r.contains("/dev/udp/") {
                f.add("reverse-shell", "redirects to /dev/tcp|udp");
            }
            if is_block_device(r) {
                f.add("destructive", format!("writes directly to block device `{r}`"));
            }
        }
        for w in &cmd.words {
            if w.text.contains("/dev/tcp/") || w.text.contains("/dev/udp/") {
                f.add("reverse-shell", "uses /dev/tcp|udp");
            }
            if is_secret_path(&w.text) {
                f.secret(&w.text);
                secret_src[ci] = true;
            }
            if refs_secret_var(&w.text) {
                secret_src[ci] = true;
            }
            if word_is_downloader(&w.text) {
                has_downloader = true;
                dl_src[ci] = true;
            }
        }

        let Some(pi) = program_index(&cmd.words) else { continue };
        let p = prog_name(&cmd.words[pi].text);
        let args: Vec<&str> = cmd.words[pi + 1..].iter().map(|w| w.text.as_str()).collect();
        progs[ci] = p.clone();

        // Substitutions: analyze inner commands; executing downloaded text is download-exec.
        let mut sub_downloads = false;
        for w in &cmd.words {
            for s in &w.subs {
                sub_downloads |= analyze(s, depth + 1, f);
            }
        }
        if sub_downloads && is_exec_sink(&p) {
            f.add("download-exec", format!("`{p}` executes the output of a download"));
        }

        if is_downloader(&p, &args) {
            has_downloader = true;
            dl_src[ci] = true;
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
                    for lit in string_literals(code) {
                        has_downloader |= analyze(&lit, depth + 1, f);
                    }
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
    for (i, p) in progs.iter().enumerate() {
        let p = p.as_str();
        if is_exec_sink(p) && got_dl[i] {
            f.add("download-exec", format!("downloaded content is piped into `{p}`"));
        }
        if is_exec_sink(p) && got_decoded[i] {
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
