//! Static Pickle opcode walker: lists every import a pickle stream would perform on load,
//! without executing anything. Imports are what make a pickle dangerous (`find_class`
//! runs before any REDUCE), so judging the import list is far harder to evade than
//! matching byte substrings.

use std::collections::HashMap;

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

/// Walk one pickle up to and including STOP. `None` means malformed or truncated input.
fn walk_one(r: &mut Reader, w: &mut PickleWalk) -> Option<()> {
    let mut memo: HashMap<u64, Option<String>> = HashMap::new();
    // The two most recent stack pushes: `Some(s)` for a string, `None` for anything else.
    // CPython's pickler emits the module and name pushes right before STACK_GLOBAL.
    let mut last: [Option<String>; 2] = [None, None];
    let import = |w: &mut PickleWalk, m: String, n: String| {
        if w.imports.len() < MAX_IMPORTS {
            w.imports.push((m, n));
        }
    };
    loop {
        let op = r.take(1)?[0];
        // Some(v): the opcode pushes v. None: it leaves the push history alone.
        let pushed: Option<Option<String>> = match op {
            b'.' => return Some(()),
            // Neutral: protocol, framing and memo stores.
            0x80 => r.take(1).map(|_| None)?,
            0x95 => r.take(8).map(|_| None)?,
            0x94 => {
                let idx = memo.len() as u64;
                memo.insert(idx, last[1].clone());
                None
            }
            b'q' | b'r' | b'p' => {
                let idx = match op {
                    b'q' => r.uint(1)?,
                    b'r' => r.uint(4)?,
                    _ => line_int(r.line()?)?,
                };
                memo.insert(idx, last[1].clone());
                None
            }
            b'h' | b'j' | b'g' => {
                let idx = match op {
                    b'h' => r.uint(1)?,
                    b'j' => r.uint(4)?,
                    _ => line_int(r.line()?)?,
                };
                Some(memo.get(&idx).cloned().flatten())
            }
            // Strings (usable as STACK_GLOBAL operands).
            0x8c | b'U' => Some(Some(text(r.sized(1)?))),
            b'X' | b'T' => Some(Some(text(r.sized(4)?))),
            0x8d => Some(Some(text(r.sized(8)?))),
            b'V' => Some(Some(text(r.line()?))),
            b'S' => {
                let s = text(r.line()?);
                Some(Some(s.trim_matches(|c| c == '\'' || c == '"').to_string()))
            }
            // Other operands.
            b'C' | 0x8a => r.sized(1).map(|_| Some(None))?,
            b'B' | 0x8b => r.sized(4).map(|_| Some(None))?,
            0x8e | 0x96 => r.sized(8).map(|_| Some(None))?,
            b'K' => r.take(1).map(|_| Some(None))?,
            b'M' => r.take(2).map(|_| Some(None))?,
            b'J' => r.take(4).map(|_| Some(None))?,
            b'G' => r.take(8).map(|_| Some(None))?,
            b'I' | b'L' | b'F' | b'P' => r.line().map(|_| Some(None))?,
            // Imports.
            b'c' | b'i' => {
                let m = text(r.line()?);
                let n = text(r.line()?);
                import(w, m, n);
                Some(None)
            }
            0x93 => {
                match (&last[0], &last[1]) {
                    (Some(m), Some(n)) => import(w, m.clone(), n.clone()),
                    _ => w.dynamic_import = true,
                }
                Some(None)
            }
            0x82..=0x84 => {
                r.take(match op {
                    0x82 => 1,
                    0x83 => 2,
                    _ => 4,
                })?;
                w.extension_import = true;
                Some(None)
            }
            // No operand.
            b'(' | b'0' | b'1' | b'2' | b'N' | b'R' | b'a' | b'b' | b'd' | b'}' | b'e' | b'l'
            | b']' | b'o' | b's' | b't' | b')' | b'u' | b'Q' | 0x81 | 0x85 | 0x86 | 0x87 | 0x88
            | 0x89 | 0x8f | 0x90 | 0x91 | 0x92 | 0x97 | 0x98 => Some(None),
            _ => return None,
        };
        if let Some(v) = pushed {
            last = [last[1].take(), v];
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
