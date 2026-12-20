//! Static Pickle opcode walker: lists every import a pickle stream would perform on load,
//! without executing anything. Imports are what make a pickle dangerous (`find_class`
//! runs before any REDUCE), so judging the import list is far harder to evade than
//! matching byte substrings.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// What a walk over one pickle stream found.
#[derive(Debug, Default)]
pub(crate) struct PickleWalk {
    /// `(module, name)` for every GLOBAL / INST / resolvable STACK_GLOBAL, in stream order.
    pub imports: Vec<(String, String)>,
    /// A STACK_GLOBAL whose module or name was not a literal string (computed at load time).
    pub dynamic_import: bool,
    /// EXT1/EXT2/EXT4: imports through the copyreg extension registry.
    pub extension_import: bool,
    /// The walk ended at STOP with every opcode understood.
    pub complete: bool,
    /// A STACK_GLOBAL operand came from a memo slot past the bookkeeping cap, so the
    /// import could not be resolved (not known to be computed either).
    pub unresolved_import: bool,
    /// String bytes the walk copied (pushes plus memo stores); bounds walker memory.
    pub copied_bytes: usize,
}

const MAX_IMPORTS: usize = 10_000;

/// True for a binary (protocol 2-5) pickle header. Protocol 0/1 are not sniffed:
/// any text file starting with `c` or `(` would match.
pub(crate) fn looks_like_binary_pickle(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0x80 && (2..=5).contains(&bytes[1])
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn uint(&mut self, n: usize) -> Option<u64> {
        let b = self.take(n)?;
        Some(b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | x as u64))
    }
    fn sized(&mut self, len_bytes: usize) -> Option<&'a [u8]> {
        let n = usize::try_from(self.uint(len_bytes)?).ok()?;
        self.take(n)
    }
    fn line(&mut self) -> Option<&'a [u8]> {
        let rest = self.data.get(self.pos..)?;
        let nl = rest.iter().position(|&b| b == b'\n')?;
        self.pos += nl + 1;
        Some(&rest[..nl])
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .trim_end_matches('\r')
        .to_string()
}

fn line_int(b: &[u8]) -> Option<u64> {
    text(b).trim().parse().ok()
}

/// Walk every pickle in `data`. Legacy (non-zip) `torch.save` files hold several pickles
/// back to back, so the walk continues after STOP while another protocol header follows.
pub(crate) fn walk(data: &[u8]) -> PickleWalk {
    let mut w = PickleWalk::default();
    let mut r = Reader { data, pos: 0 };
    loop {
        match walk_one(&mut r, &mut w) {
            Some(()) => {
                if r.data.get(r.pos) == Some(&0x80) {
                    continue;
                }
                w.complete = true;
                return w;
            }
            None => {
                w.complete = false;
                return w;
            }
        }
    }
}

/// A tracked stack value. `Rc` makes memo stores and DUP a pointer copy, never a string copy.
#[derive(Clone)]
enum Val {
    /// A short string (a possible STACK_GLOBAL operand).
    Str(Rc<str>),
    /// Anything else, including strings too long to be module or attribute names.
    Other,
    /// Fetched from a memo slot the walker did not record (past its cap).
    Unknown,
}

/// Longest string kept as a possible STACK_GLOBAL operand. Module and attribute names are
/// short; a longer operand is treated as computed (and so flagged), never copied.
const MAX_OPERAND_LEN: usize = 256;
/// Bounds on walker bookkeeping, whatever the input: past them the walk stops as incomplete.
const MAX_STACK: usize = 1 << 20;
const MAX_MEMO: usize = 1 << 20;

/// Walk one pickle up to and including STOP. `None` means malformed or truncated input
/// (including a stack underflow, where the real unpickler would also stop).
fn walk_one(r: &mut Reader, w: &mut PickleWalk) -> Option<()> {
    // Memo keys (so MEMOIZE indexes match Python's len(memo)) and the values worth keeping:
    // only strings and unknowns; a recorded key missing from `memo_vals` holds `Other`.
    let mut memo_keys: HashSet<u64> = HashSet::new();
    let mut memo_vals: HashMap<u64, Val> = HashMap::new();
    let mut memo_len: u64 = 0;
    let mut memo_overflow = false;
    // The unpickler stack, modelled exactly for the opcodes that move values around, so
    // STACK_GLOBAL sees the same two operands the real unpickler would.
    let mut stack: Vec<Val> = Vec::new();
    let mut marks: Vec<usize> = Vec::new();
    let import = |w: &mut PickleWalk, m: String, n: String| {
        if w.imports.len() < MAX_IMPORTS {
            w.imports.push((m, n));
        }
    };
    let string = |w: &mut PickleWalk, b: &[u8]| -> Val {
        if b.len() > MAX_OPERAND_LEN {
            return Val::Other;
        }
        w.copied_bytes += b.len();
        Val::Str(Rc::from(text(b)))
    };
    loop {
        let floor = marks.last().copied().unwrap_or(0);
        // Values above the current mark, as `pop` below may take them.
        let avail = stack.len() - floor;
        let op = r.take(1)?[0];
        // (values popped above the mark, value pushed)
        let (pops, push): (usize, Option<Val>) = match op {
            b'.' => return Some(()),
            // Neutral: protocol, framing.
            0x80 => r.take(1).map(|_| (0, None))?,
            0x95 => r.take(8).map(|_| (0, None))?,
            // Memo stores read the top of the stack.
            0x94 | b'q' | b'r' | b'p' => {
                let idx = match op {
                    0x94 => memo_len,
                    b'q' => r.uint(1)?,
                    b'r' => r.uint(4)?,
                    _ => line_int(r.line()?)?,
                };
                if avail == 0 {
                    return None;
                }
                let top = stack.last().cloned().unwrap_or(Val::Other);
                let known = memo_keys.contains(&idx);
                if op == 0x94 || !known {
                    memo_len += 1;
                }
                if known || memo_keys.len() < MAX_MEMO {
                    memo_keys.insert(idx);
                    match top {
                        Val::Other => memo_vals.remove(&idx),
                        v => memo_vals.insert(idx, v),
                    };
                } else {
                    memo_overflow = true;
                }
                (0, None)
            }
            b'h' | b'j' | b'g' => {
                let idx = match op {
                    b'h' => r.uint(1)?,
                    b'j' => r.uint(4)?,
                    _ => line_int(r.line()?)?,
                };
                let v = match memo_vals.get(&idx) {
                    Some(v) => v.clone(),
                    None if !memo_keys.contains(&idx) && memo_overflow => Val::Unknown,
                    None => Val::Other,
                };
                (0, Some(v))
            }
            // Strings (usable as STACK_GLOBAL operands).
            0x8c | b'U' => (0, Some(string(w, r.sized(1)?))),
            b'X' | b'T' => (0, Some(string(w, r.sized(4)?))),
            0x8d => (0, Some(string(w, r.sized(8)?))),
            b'V' => (0, Some(string(w, r.line()?))),
            b'S' => {
                let l = r.line()?;
                let l = l.strip_suffix(b"\r").unwrap_or(l);
                let l = l.strip_prefix(b"'").or_else(|| l.strip_prefix(b"\"")).unwrap_or(l);
                let l = l.strip_suffix(b"'").or_else(|| l.strip_suffix(b"\"")).unwrap_or(l);
                (0, Some(string(w, l)))
            }
            // Other operands.
            b'C' | 0x8a => r.sized(1).map(|_| (0, Some(Val::Other)))?,
            b'B' | 0x8b => r.sized(4).map(|_| (0, Some(Val::Other)))?,
            0x8e | 0x96 => r.sized(8).map(|_| (0, Some(Val::Other)))?,
            b'K' => r.take(1).map(|_| (0, Some(Val::Other)))?,
            b'M' => r.take(2).map(|_| (0, Some(Val::Other)))?,
            b'J' => r.take(4).map(|_| (0, Some(Val::Other)))?,
            b'G' => r.take(8).map(|_| (0, Some(Val::Other)))?,
            b'I' | b'L' | b'F' | b'P' => r.line().map(|_| (0, Some(Val::Other)))?,
            // Imports.
            b'c' => {
                let m = text(r.line()?);
                let n = text(r.line()?);
                import(w, m, n);
                (0, Some(Val::Other))
            }
            // INST imports first, then instantiates with the values above the mark.
            b'i' => {
                let m = text(r.line()?);
                let n = text(r.line()?);
                import(w, m, n);
                stack.truncate(floor);
                marks.pop()?;
                (0, Some(Val::Other))
            }
            0x93 => {
                if avail < 2 {
                    return None;
                }
                match (&stack[stack.len() - 2], &stack[stack.len() - 1]) {
                    (Val::Str(m), Val::Str(n)) => import(w, m.to_string(), n.to_string()),
                    (Val::Other, _) | (_, Val::Other) => w.dynamic_import = true,
                    _ => w.unresolved_import = true,
                }
                (2, Some(Val::Other))
            }
            0x82..=0x84 => {
                r.take(match op {
                    0x82 => 1,
                    0x83 => 2,
                    _ => 4,
                })?;
                w.extension_import = true;
                (0, Some(Val::Other))
            }
            // Stack shuffles.
            b'(' => {
                if marks.len() >= MAX_STACK {
                    return None;
                }
                marks.push(stack.len());
                (0, None)
            }
            b'0' => {
                // CPython's POP drops a mark when no value sits above it.
                if avail == 0 {
                    marks.pop()?;
                    (0, None)
                } else {
                    (1, None)
                }
            }
            b'2' => {
                if avail == 0 {
                    return None;
                }
                (0, Some(stack.last().cloned().unwrap_or(Val::Other)))
            }
            // Pop everything above the mark.
            b'1' | b'e' | b'u' | 0x90 | b't' | b'l' | b'd' | 0x91 | b'o' => {
                stack.truncate(floor);
                marks.pop()?;
                let pushes = matches!(op, b't' | b'l' | b'd' | 0x91 | b'o');
                (0, pushes.then_some(Val::Other))
            }
            // Fixed arity: (values consumed, pushes a result).
            b'N' | b'}' | b')' | b']' | 0x88 | 0x89 | 0x8f | 0x97 => (0, Some(Val::Other)),
            0x85 | b'Q' | 0x98 => (1, Some(Val::Other)),
            b'R' | 0x86 | 0x81 => (2, Some(Val::Other)),
            0x87 | 0x92 => (3, Some(Val::Other)),
            b'a' | b'b' => (1, None),
            b's' => (2, None),
            _ => return None,
        };
        if pops > avail {
            return None;
        }
        stack.truncate(stack.len() - pops);
        if let Some(v) = push {
            if stack.len() >= MAX_STACK {
                return None;
            }
            stack.push(v);
        }
    }
}

/// Modules whose import from a pickle means code execution, file or network access, or a
/// further import. Python 2 spellings are included (protocol < 3 remaps them on load).
const DANGEROUS_MODULES: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "_posixsubprocess",
    "pty",
    "runpy",
    "shutil",
    "webbrowser",
    "socket",
    "socketserver",
    "SocketServer",
    "urllib",
    "urllib2",
    "urllib3",
    "requests",
    "http",
    "httplib",
    "ftplib",
    "smtplib",
    "telnetlib",
    "ctypes",
    "importlib",
    "imp",
    "zipimport",
    "code",
    "codeop",
    "marshal",
    "pickle",
    "_pickle",
    "cPickle",
    "dill",
    "sys",
    "commands",
    "popen2",
    "platform",
    "asyncio",
    "multiprocessing",
    "pip",
    "setuptools",
    "distutils",
    "ensurepip",
    "venv",
    "tempfile",
    "glob",
    "io",
    "_io",
    "timeit",
    "pdb",
    "bdb",
    "trace",
    "profile",
    "cProfile",
    "signal",
    // Known gadgets that spawn processes or run code from benign-looking stdlib modules.
    "pydoc",
    "_osx_support",
    "_aix_support",
];

/// `builtins` members that run code, open files or reach other objects by name.
const DANGEROUS_BUILTINS: &[&str] = &[
    "eval",
    "exec",
    "execfile",
    "compile",
    "open",
    "file",
    "__import__",
    "input",
    "breakpoint",
    "globals",
    "locals",
    "vars",
    "getattr",
    "setattr",
    "delattr",
    "apply",
    "reload",
];

/// Callables that run commands or code whatever module path they are reached through.
const DANGEROUS_CALLABLES: &[&str] = &[
    "system",
    "popen",
    "popen2",
    "popen3",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execlp",
    "spawnv",
    "spawnve",
    "spawnl",
    "spawnlp",
    "getoutput",
    "getstatusoutput",
    "check_output",
    "check_call",
    "_run_code",
    "run_path",
    "run_module",
    // numpy.testing `runstring` (exec), uuid `_get_command_stdout` (subprocess).
    "runstring",
    "_get_command_stdout",
    // operator call/getattr primitives: call any method or reach any attribute by name.
    "methodcaller",
    "attrgetter",
];

/// Why importing `module.name` from a pickle is dangerous, or `None` if it is not.
pub(crate) fn dangerous_import(module: &str, name: &str) -> Option<String> {
    let top = module.split('.').next().unwrap_or("");
    let builtins = matches!(top, "builtins" | "__builtin__" | "__builtins__");
    if DANGEROUS_MODULES.contains(&top) {
        return Some(format!(
            "module `{top}` gives command, file or network access"
        ));
    }
    // Protocol 4+ resolves a dotted name with getattr, so `collections._sys.x` or
    // `torch.serialization.os.system` reach a dangerous module through a benign one.
    let parts: Vec<&str> = name.split('.').collect();
    let (last, path) = parts.split_last()?;
    for seg in path {
        let s = seg.trim_start_matches('_');
        if DANGEROUS_MODULES.contains(&s) || matches!(s, "builtins" | "builtin" | "builtins__") {
            return Some(format!(
                "name reaches module `{s}` through attribute lookup"
            ));
        }
    }
    if builtins && DANGEROUS_BUILTINS.contains(last) {
        return Some(format!(
            "builtin `{last}` runs code or reaches arbitrary objects"
        ));
    }
    if DANGEROUS_CALLABLES.contains(last) {
        return Some(format!("`{last}` runs commands or code"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memo_bomb(len: usize, memoizes: usize) -> Vec<u8> {
        let mut p = vec![0x80, 0x04, 0x8d];
        p.extend_from_slice(&(len as u64).to_le_bytes());
        p.extend(std::iter::repeat_n(b'a', len));
        p.extend(std::iter::repeat_n(0x94, memoizes));
        p.push(b'.');
        p
    }

    #[test]
    fn memo_amplification_stays_bounded() {
        // One string memoized half a million times: the walker must not copy it each time.
        for len in [200, 1000] {
            let p = memo_bomb(len, 1 << 19);
            let w = walk(&p);
            assert!(w.complete);
            assert!(w.copied_bytes <= 1024, "len {len}: copied {} bytes", w.copied_bytes);
        }
    }
}
