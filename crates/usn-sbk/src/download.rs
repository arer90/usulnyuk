//! Download & first-run check: the checks that stop most real infections at the moment a
//! file lands in Downloads or is about to be opened, before any signature exists for it.
//!
//! Looks at what the file really is (magic bytes), what it pretends to be (name and
//! extension), where it came from (Windows Mark-of-the-Web), and the delivery tricks
//! attackers rely on: disguised executables, right-to-left-override names, disk images
//! that strip Mark-of-the-Web, shortcuts, macro documents, archives hiding executables,
//! and HTML smuggling. Content scanning (hashes, YARA, webshells) is done separately by
//! [`crate::SbkScanner`]; [`assess_bytes`] adds these delivery checks on top.
//!
//! Verdicts: `quarantine` only for high-confidence deception, `warn` for risky types that
//! are often legitimate (installers, scripts), `allow` otherwise.

use crate::{Detection, ThreatLevel};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Warn,
    Quarantine,
}

/// Windows Mark-of-the-Web (`:Zone.Identifier` alternate data stream).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// 0 local, 1 intranet, 2 trusted, 3 internet, 4 restricted.
    pub zone_id: Option<u8>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

impl Origin {
    pub fn parse(zone_identifier: &str) -> Self {
        let mut o = Origin::default();
        for line in zone_identifier.lines() {
            let (k, v) = match line.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
                None => continue,
            };
            match k.as_str() {
                "zoneid" => o.zone_id = v.parse().ok(),
                "hosturl" => o.host_url = Some(v),
                "referrerurl" => o.referrer_url = Some(v),
                _ => {}
            }
        }
        o
    }
    fn is_internet(&self) -> bool {
        matches!(self.zone_id, Some(3 | 4))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assessment {
    pub target: String,
    pub verdict: Verdict,
    pub kind: String,
    pub origin: Option<Origin>,
    pub detections: Vec<Detection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pe,
    Elf,
    MachO,
    Shortcut,
    DiskImage,
    Ole,
    Zip,
    Rar,
    SevenZip,
    Script,
    Html,
    Other,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Pe => "windows-executable",
            Kind::Elf => "linux-executable",
            Kind::MachO => "macos-executable",
            Kind::Shortcut => "windows-shortcut",
            Kind::DiskImage => "disk-image",
            Kind::Ole => "ole-document",
            Kind::Zip => "zip-container",
            Kind::Rar => "rar-archive",
            Kind::SevenZip => "7z-archive",
            Kind::Script => "script",
            Kind::Html => "html",
            Kind::Other => "other",
        }
    }
    fn is_binary_exec(self) -> bool {
        matches!(self, Kind::Pe | Kind::Elf | Kind::MachO)
    }
}

fn sniff(b: &[u8]) -> Kind {
    let at = |off: usize, sig: &[u8]| b.len() >= off + sig.len() && &b[off..off + sig.len()] == sig;
    if at(0, b"MZ") {
        Kind::Pe
    } else if at(0, b"\x7fELF") {
        Kind::Elf
    } else if at(0, &[0xCF, 0xFA, 0xED, 0xFE]) || at(0, &[0xCE, 0xFA, 0xED, 0xFE]) || at(0, &[0xCA, 0xFE, 0xBA, 0xBE]) {
        Kind::MachO
    } else if at(0, &[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        Kind::Shortcut
    } else if at(0x8001, b"CD001") || at(0, b"vhdxfile") || (b.len() >= 512 && &b[b.len() - 512..b.len() - 504] == b"conectix") {
        Kind::DiskImage
    } else if at(0, &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        Kind::Ole
    } else if at(0, b"PK\x03\x04") {
        Kind::Zip
    } else if at(0, b"Rar!") {
        Kind::Rar
    } else if at(0, &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        Kind::SevenZip
    } else if at(0, b"#!") {
        Kind::Script
    } else {
        let head = String::from_utf8_lossy(&b[..b.len().min(512)]).to_ascii_lowercase();
        if head.contains("<html") || head.contains("<!doctype html") || head.contains("<svg") {
            Kind::Html
        } else {
            Kind::Other
        }
    }
}

const EXEC_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "cpl", "msi", "msix", "msixbundle", "appx", "appxbundle", "dll", "sys", "jar",
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "reg", "chm", "msc",
    "sh", "bash", "zsh", "command", "run", "bin", "appimage", "deb", "rpm", "pkg", "dmg", "app", "apk", "py", "pyw",
];
const SHORTCUT_EXT: &[&str] = &["lnk", "url", "scf", "library-ms", "searchconnector-ms", "appref-ms", "settingcontent-ms"];
const CONTAINER_EXT: &[&str] = &["iso", "img", "vhd", "vhdx"];
/// Extensions people open without expecting code to run.
const LURE_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "hwp", "hwpx", "txt", "rtf", "csv", "jpg", "jpeg", "png",
    "gif", "bmp", "webp", "mp3", "mp4", "mov", "avi", "mkv", "wav", "zip", "rar", "7z", "html", "htm",
];

fn ext_of(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Unicode bidi controls used to make `invoice_exe.pdf` display while really being `.exe`.
fn has_bidi_override(name: &str) -> bool {
    name.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'))
}

/// `report.pdf.exe`, `photo.jpg   .scr`: a lure extension right before an executable one.
fn double_extension(name: &str) -> Option<(String, String)> {
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts[parts.len() - 1];
    let prev = parts[parts.len() - 2].trim();
    if (EXEC_EXT.contains(&last) || SHORTCUT_EXT.contains(&last)) && LURE_EXT.contains(&prev) {
        Some((prev.to_string(), last.to_string()))
    } else {
        None
    }
}

/// File names inside a ZIP (central directory), bounded.
fn zip_names(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 46 <= b.len() && out.len() < 4096 {
        if &b[i..i + 4] == b"PK\x01\x02" {
            let n = u16::from_le_bytes([b[i + 28], b[i + 29]]) as usize;
            if i + 46 + n <= b.len() {
                out.push(String::from_utf8_lossy(&b[i + 46..i + 46 + n]).into_owned());
            }
            i += 46 + n;
        } else {
            i += 1;
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && memchr::memmem::find(hay, needle).is_some()
}

fn det(target: &str, rule: &str, level: ThreatLevel, detail: String) -> Detection {
    Detection { rule_id: rule.into(), category: "download".into(), level, target: target.into(), detail, blake3: None }
}

/// Assess file content as if it had arrived at `path`. `origin` is its Mark-of-the-Web, if known.
pub fn assess_bytes(path: &Path, bytes: &[u8], origin: Option<Origin>) -> Assessment {
    let target = path.display().to_string();
    let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = ext_of(&name);
    let kind = sniff(bytes);
    let mut d = Vec::new();
    let from_internet = origin.as_ref().is_some_and(Origin::is_internet);
    let src = origin
        .as_ref()
        .and_then(|o| o.host_url.clone().or_else(|| o.referrer_url.clone()))
        .map(|u| format!(" (from {u})"))
        .unwrap_or_default();

    // ---- high confidence: deception about what the file is
    if has_bidi_override(&name) {
        d.push(det(&target, "SBK-DL-RTLO-NAME", ThreatLevel::Critical, "file name uses Unicode direction overrides to disguise its real extension".into()));
    }
    if let Some((lure, real)) = double_extension(&name) {
        d.push(det(&target, "SBK-DL-DOUBLE-EXTENSION", ThreatLevel::Critical, format!("looks like .{lure} but is .{real}")));
    }
    if kind.is_binary_exec() && LURE_EXT.contains(&ext.as_str()) && !matches!(ext.as_str(), "zip" | "rar" | "7z") {
        d.push(det(&target, "SBK-DL-MASQUERADE", ThreatLevel::Critical, format!("{} content disguised with a .{ext} extension", kind.name())));
    }
    if kind == Kind::Zip {
        let names = zip_names(bytes);
        if let Some(n) = names.iter().find(|n| {
            let base = n.rsplit(['/', '\\']).next().unwrap_or(n);
            has_bidi_override(base) || double_extension(base).is_some()
        }) {
            d.push(det(&target, "SBK-DL-ARCHIVE-MASQUERADE", ThreatLevel::Critical, format!("archive hides a disguised file `{n}`")));
        } else if let Some(n) = names.iter().find(|n| {
            let e = ext_of(n);
            EXEC_EXT.contains(&e.as_str()) || SHORTCUT_EXT.contains(&e.as_str()) || CONTAINER_EXT.contains(&e.as_str())
        }) {
            // Office files are ZIPs too; only flag real archives.
            if !matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "hwpx" | "jar" | "apk" | "msix" | "appx") {
                d.push(det(&target, "SBK-DL-ARCHIVE-EXECUTABLE", ThreatLevel::Medium, format!("archive contains executable or shortcut `{n}`{src}")));
            }
        }
        if names.iter().any(|n| n.to_ascii_lowercase().ends_with("vbaproject.bin")) {
            d.push(det(&target, "SBK-DL-MACRO-DOCUMENT", ThreatLevel::Medium, format!("document contains VBA macros{src}")));
        }
    }

    // ---- risky but often legitimate: warn
    if kind == Kind::Ole && contains(bytes, b"_VBA_PROJECT") {
        d.push(det(&target, "SBK-DL-MACRO-DOCUMENT", ThreatLevel::Medium, format!("document contains VBA macros{src}")));
    }
    if kind == Kind::DiskImage || CONTAINER_EXT.contains(&ext.as_str()) {
        d.push(det(&target, "SBK-DL-DISK-IMAGE", ThreatLevel::Medium, format!("disk image: files inside lose the downloaded-from-internet mark{src}")));
    }
    if kind == Kind::Shortcut || SHORTCUT_EXT.contains(&ext.as_str()) {
        d.push(det(&target, "SBK-DL-SHORTCUT", ThreatLevel::Medium, format!("shortcut file can launch any command{src}")));
    }
    if kind == Kind::Html && (contains(bytes, b"msSaveOrOpenBlob") || (contains(bytes, b"new Blob(") && contains(bytes, b"atob("))) {
        d.push(det(&target, "SBK-DL-HTML-SMUGGLING", ThreatLevel::Medium, format!("page assembles a file in the browser (HTML smuggling){src}")));
    }
    let executable = kind.is_binary_exec() || kind == Kind::Script || EXEC_EXT.contains(&ext.as_str());
    if executable && from_internet {
        d.push(det(&target, "SBK-DL-EXECUTABLE-FROM-INTERNET", ThreatLevel::Medium, format!("downloaded program or script{src}: run only if you trust the publisher")));
    }

    let verdict = if d.iter().any(|x| matches!(x.level, ThreatLevel::Critical | ThreatLevel::High)) {
        Verdict::Quarantine
    } else if d.is_empty() {
        Verdict::Allow
    } else {
        Verdict::Warn
    };
    Assessment { target, verdict, kind: kind.name().into(), origin, detections: d }
}

/// Read the Mark-of-the-Web for `path` (Windows NTFS only; `None` elsewhere or when absent).
pub fn read_origin(path: &Path) -> Option<Origin> {
    if !cfg!(windows) {
        return None;
    }
    let ads = format!("{}:Zone.Identifier", path.display());
    std::fs::read_to_string(ads).ok().map(|s| Origin::parse(&s))
}

/// Read up to `max_bytes` of `path` and assess it with its Mark-of-the-Web.
pub fn assess_file(path: &Path, max_bytes: usize) -> std::io::Result<Assessment> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?.take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(assess_bytes(path, &buf, read_origin(path)))
}

#[cfg(test)]
mod tests {

    #[test]
    fn byte_search_handles_edges() {
        assert!(!contains(b"abc", b""));
        assert!(!contains(b"ab", b"abc"));
        assert!(contains(b"xxabc", b"abc"));
        assert!(contains(b"abcab", b"ab"));
        assert!(!contains(b"", b"a"));
    }
    use super::*;

    const PE: &[u8] = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00";
    fn internet() -> Option<Origin> {
        Some(Origin::parse("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/file\r\n"))
    }
    fn a(name: &str, bytes: &[u8], o: Option<Origin>) -> Assessment {
        assess_bytes(Path::new(name), bytes, o)
    }
    fn rules(x: &Assessment) -> Vec<&str> {
        x.detections.iter().map(|d| d.rule_id.as_str()).collect()
    }

    #[test]
    fn disguised_executables_are_quarantined() {
        for name in ["invoice.pdf.exe", "photo.jpg   .scr", "Report.DOCX.lnk"] {
            assert_eq!(a(name, PE, None).verdict, Verdict::Quarantine, "{name}");
        }
        let x = a("statement.pdf", PE, None);
        assert_eq!(x.verdict, Verdict::Quarantine);
        assert!(rules(&x).contains(&"SBK-DL-MASQUERADE"));
        let rtlo = a("invoice\u{202E}fdp.exe", PE, None);
        assert!(rules(&rtlo).contains(&"SBK-DL-RTLO-NAME"));
    }

    #[test]
    fn archive_hiding_a_disguised_file_is_quarantined() {
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend_from_slice(&[0; 26]);
        let name = b"docs/contract.pdf.exe";
        let mut cd = b"PK\x01\x02".to_vec();
        cd.extend_from_slice(&[0; 24]);
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 16]);
        cd.extend_from_slice(name);
        zip.extend_from_slice(&cd);
        assert_eq!(a("contract.zip", &zip, None).verdict, Verdict::Quarantine);
    }

    #[test]
    fn risky_delivery_types_warn() {
        let mut iso = vec![0u8; 0x8010];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert!(rules(&a("setup.iso", &iso, internet())).contains(&"SBK-DL-DISK-IMAGE"));
        let lnk = [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0, 0];
        assert_eq!(a("Readme.lnk", &lnk, None).verdict, Verdict::Warn);
        let mut ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        ole.extend_from_slice(b"....._VBA_PROJECT....");
        assert!(rules(&a("budget.xls", &ole, internet())).contains(&"SBK-DL-MACRO-DOCUMENT"));
        let html = b"<html><script>var b=new Blob([atob(x)]);</script></html>";
        assert!(rules(&a("view.html", html, internet())).contains(&"SBK-DL-HTML-SMUGGLING"));
        let x = a("tool-setup.exe", PE, internet());
        assert_eq!(x.verdict, Verdict::Warn);
        assert!(x.detections[0].detail.contains("example.invalid"));
    }

    #[test]
    fn ordinary_files_are_allowed() {
        assert_eq!(a("notes.txt", b"hello world", internet()).verdict, Verdict::Allow);
        assert_eq!(a("photo.jpg", &[0xFF, 0xD8, 0xFF, 0xE0, 0, 0], internet()).verdict, Verdict::Allow);
        assert_eq!(a("my.report.v2.pdf", b"%PDF-1.7", internet()).verdict, Verdict::Allow);
        // Locally built executables (no internet mark) are not flagged.
        assert_eq!(a("target/release/app.exe", PE, None).verdict, Verdict::Allow);
        let docx = b"PK\x03\x04word/document.xml";
        assert_eq!(a("letter.docx", docx, internet()).verdict, Verdict::Allow);
    }

    #[test]
    fn origin_parses_zone_identifier() {
        let o = internet().unwrap();
        assert_eq!(o.zone_id, Some(3));
        assert_eq!(o.host_url.as_deref(), Some("https://example.invalid/file"));
    }
}
