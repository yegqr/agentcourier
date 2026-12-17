//! File screening: content sniffing, safe names, sensitive-path refusal and an external malware scan.
//! Everything here streams, so files of any size are checked without loading them into memory.
use crate::config::FilesCfg;
use anyhow::{Result, bail};
use blake2::{Blake2s256, Digest};
use data_encoding::HEXLOWER;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Text is checked and masked in blocks of about this size, cut at line ends.
const BLOCK: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Text,
    Data,
    Container,
    Executable,
    Unknown,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Data => "data",
            Kind::Container => "document/archive",
            Kind::Executable => "executable",
            Kind::Unknown => "unknown binary",
        }
    }
}

pub fn classify(b: &[u8]) -> Kind {
    let has = |m: &[u8]| b.starts_with(m);
    let exe: [&[u8]; 9] = [
        b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
        b"\x4c\x00\x00\x00\x01\x14\x02\x00", b"\0asm",
    ];
    let container: [&[u8]; 12] = [
        b"%PDF", b"PK\x03\x04", b"PK\x05\x06", b"\xd0\xcf\x11\xe0", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"BZh",
        b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"{\\rtf", b"MSCF",
    ];
    let data: [&[u8]; 11] = [
        b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"\x89HDF\r\n\x1a\n", b"CDF\x01", b"CDF\x02", b"\x93NUMPY", b"II*\0",
        b"MM\0*", b"%!PS",
    ];
    if exe.iter().any(|m| has(m)) {
        Kind::Executable
    } else if container.iter().any(|m| has(m)) || b.get(257..262) == Some(b"ustar") {
        Kind::Container
    } else if data.iter().any(|m| has(m)) || (has(b"RIFF") && b.get(8..12) == Some(b"WEBP")) {
        Kind::Data
    } else if !b.contains(&0) && std::str::from_utf8(b).is_ok() {
        Kind::Text
    } else {
        Kind::Unknown
    }
}

/// Text saved as UTF-16, told by its byte order mark or, without one, by NUL in every other byte (ASCII characters).
/// Returns whether it is big-endian.
pub fn utf16(head: &[u8]) -> Option<bool> {
    if head.starts_with(b"\xff\xfe") {
        return Some(false);
    }
    if head.starts_with(b"\xfe\xff") {
        return Some(true);
    }
    let head = &head[..head.len() & !1];
    let all = |at: usize, nul: bool| head.iter().skip(at).step_by(2).all(|&b| (b == 0) == nul);
    match head.len() >= 4 {
        true if all(1, true) && all(0, false) => Some(false),
        true if all(0, true) && all(1, false) => Some(true),
        _ => None,
    }
}

/// Decodes UTF-16 to UTF-8, so such text is checked like any other. Unpaired surrogates become U+FFFD.
pub struct Utf16<R> {
    inner: R,
    be: bool,
    raw: Vec<u8>,
    out: Vec<u8>,
    at: usize,
}

impl<R: Read> Utf16<R> {
    pub fn new(inner: R, be: bool) -> Self {
        Utf16 { inner, be, raw: vec![], out: vec![], at: 0 }
    }
}

impl<R: Read> Read for Utf16<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.out.len() {
            self.out.clear();
            self.at = 0;
            let had = self.raw.len();
            self.raw.resize(had + (64 << 10), 0);
            let n = self.inner.read(&mut self.raw[had..])?;
            self.raw.truncate(had + n);
            if self.raw.is_empty() {
                return Ok(0);
            }
            let be = self.be;
            let mut units: Vec<u16> = self.raw.as_chunks::<2>().0.iter().map(|&c| if be { u16::from_be_bytes(c) } else { u16::from_le_bytes(c) }).collect();
            let mut keep = self.raw.len() % 2;
            if n == 0 {
                // An odd byte at the very end is not a character.
                units.extend((keep == 1).then_some(0xFFFD));
                keep = 0;
            } else if units.last().is_some_and(|u| (0xD800..0xDC00).contains(u)) {
                // A high surrogate pairs with the next unit, which has not been read yet.
                units.pop();
                keep += 2;
            }
            for c in char::decode_utf16(units) {
                let mut b = [0; 4];
                self.out.extend_from_slice(c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b).as_bytes());
            }
            self.raw.drain(..self.raw.len() - keep);
        }
        let n = (&self.out[self.at..]).read(buf)?;
        self.at += n;
        Ok(n)
    }
}

/// Hashes and copies every byte read through it.
struct Tee<R, W> {
    inner: R,
    hash: Blake2s256,
    out: W,
    total: u64,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.out.write_all(&buf[..n])?;
        self.total += n as u64;
        Ok(n)
    }
}

const RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
    "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Extensions a desktop may run or interpret on double-click.
const RISKY_EXT: &[&str] = &[
    "exe", "com", "scr", "bat", "cmd", "pif", "vbs", "vbe", "vb", "js", "jse", "wsf", "wsh", "ws", "wsc", "sct", "shb", "shs", "hta", "cpl",
    "msc", "msi", "msp", "msix", "msixbundle", "appx", "appxbundle", "appinstaller", "lnk", "url", "scf", "reg", "ps1", "psm1", "psd1",
    "ps1xml", "py", "pyw", "pyz", "pyzw", "jar", "jnlp", "application", "gadget", "desktop", "library-ms", "settingcontent-ms",
    "appref-ms", "searchconnector-ms", "diagcab", "xll", "rdp", "theme", "themepack", "iso", "img", "vhd", "vhdx", "chm", "inf",
    "command", "tool", "terminal", "fileloc", "sh",
];

pub fn safe_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let s: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    let mut s = s.trim_start_matches('.').trim_end_matches('.').to_string();
    s.truncate(100);
    if s.is_empty() {
        s = "file".into();
    }
    if RESERVED.contains(&s.split('.').next().unwrap_or("").to_ascii_uppercase().as_str()) {
        s.insert(0, '_');
    }
    if s.rsplit_once('.').is_some_and(|(_, e)| RISKY_EXT.contains(&e.to_ascii_lowercase().as_str())) {
        s.push_str(".txt");
    }
    s
}

/// Credentials and keys that must never leave the machine, whatever an agent is told.
pub fn sensitive(p: &Path) -> bool {
    const DIRS: [&str; 14] = [".ssh", ".gnupg", ".aws", ".azure", ".kube", ".agentcourier", ".agentwire", ".agora", ".docker", "gcloud", ".password-store", ".vault-token", ".terraform.d", ".config/gh"];
    const FILES: [&str; 8] = [".netrc", ".pgpass", ".git-credentials", ".npmrc", ".pypirc", "credentials", "credentials.json", "secrets.json"];
    const EXT: [&str; 9] = ["pem", "key", "p12", "pfx", "keystore", "jks", "kdbx", "ppk", "gpg"];
    let lower = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let comps: Vec<&str> = lower.split('/').collect();
    let name = comps.last().copied().unwrap_or("");
    comps.iter().any(|c| DIRS.contains(c))
        || DIRS.iter().any(|d| d.contains('/') && lower.contains(d))
        || FILES.contains(&name)
        || name == ".env"
        || name == ".envrc"
        || name.starts_with(".env.")
        || name.ends_with(".env")
        || name.ends_with(".tfstate")
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].iter().any(|k| name.starts_with(k))
        || name.rsplit_once('.').is_some_and(|(_, e)| EXT.contains(&e))
}

fn which(cmd: &str) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".bat", ".cmd"] } else { &[""] };
    std::env::split_paths(&std::env::var_os("PATH")?).flat_map(|d| exts.iter().map(move |e| d.join(format!("{cmd}{e}")))).find(|p| p.is_file())
}

/// MpCmdRun exits 2 both for "threat found" and "Defender disabled", so only use it while the service runs.
fn defender_running() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        return std::process::Command::new("sc.exe")
            .args(["query", "WinDefend"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"));
    }
    #[allow(unreachable_code)]
    false
}

fn scanner(cfg: &FilesCfg) -> Option<Vec<String>> {
    if cfg.scanner.first().is_some_and(|s| s == "off") {
        return None;
    }
    if !cfg.scanner.is_empty() {
        return Some(cfg.scanner.clone());
    }
    if cfg!(windows) {
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| "C:\\Program Files".into());
        let mp = pf.join("Windows Defender").join("MpCmdRun.exe");
        if mp.is_file() && defender_running() {
            return Some([mp.to_string_lossy().as_ref(), "-Scan", "-ScanType", "3", "-File", "{}", "-DisableRemediation"].map(String::from).to_vec());
        }
        return None;
    }
    if let Some(p) = which("clamdscan") {
        return Some(vec![p.to_string_lossy().into(), "--no-summary".into(), "--fdpass".into(), "{}".into()]);
    }
    which("clamscan").map(|p| vec![p.to_string_lossy().into(), "--no-summary".into(), "{}".into()])
}

pub fn scanner_name(cfg: &FilesCfg) -> Option<String> {
    scanner(cfg).map(|a| Path::new(&a[0]).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default())
}

/// Returns the scanner's name if it ran and found nothing; errors if it found something or failed.
async fn scan(path: &Path, cfg: &FilesCfg) -> Result<Option<String>> {
    let Some(argv) = scanner(cfg) else { return Ok(None) };
    run_scanner(&argv, path, std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)).await
}

/// Scans a whole folder holding `bytes`, such as a checked-out repository; a packed bundle hides its files from a
/// scanner. Fails closed: without a scanner nothing is accepted.
pub async fn screen_folder(dir: &Path, bytes: u64, cfg: &FilesCfg) -> Result<String> {
    let Some(mut argv) = scanner(cfg) else { bail!("blocked: a repository is accepted only after a malware scan, and no scanner is available") };
    // clamscan looks only at the top of a folder unless told to recurse; clamdscan and Defender always recurse.
    if Path::new(&argv[0]).file_stem().is_some_and(|s| s == "clamscan") && !argv.iter().any(|a| a == "-r" || a == "--recursive") {
        argv.insert(1, "--recursive".into());
    }
    match run_scanner(&argv, dir, bytes).await? {
        Some(name) => Ok(name),
        None => bail!("blocked: a repository is accepted only after a malware scan, and no scanner is available"),
    }
}

async fn run_scanner(argv: &[String], path: &Path, bytes: u64) -> Result<Option<String>> {
    let name = Path::new(&argv[0]).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let args = argv[1..].iter().map(|a| if a == "{}" { path.to_string_lossy().into_owned() } else { a.clone() });
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("malware scanner {name} could not start: {e}"),
    };
    // Large files take longer: 5 minutes plus one per GiB.
    let limit = Duration::from_secs(300 + 60 * (bytes >> 30));
    match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(Ok(o)) if o.status.success() => Ok(Some(name)),
        Ok(Ok(o)) => bail!("blocked: {name} reported a threat or could not scan (exit {})", o.status.code().unwrap_or(-1)),
        Ok(Err(e)) => bail!("malware scan failed: {e}"),
        Err(_) => bail!("malware scan timed out"),
    }
}

/// Decides whether a received file may be kept. Fails closed.
pub async fn screen(path: &Path, kind: Kind, cfg: &FilesCfg) -> Result<Option<String>> {
    if kind == Kind::Executable && !cfg.allow_executables {
        bail!("blocked: executable content");
    }
    let scanned = scan(path, cfg).await?;
    let needs_scan = cfg.require_scan || matches!(kind, Kind::Container | Kind::Unknown | Kind::Executable);
    if needs_scan && scanned.is_none() {
        bail!("blocked: {} files are accepted only after a malware scan, and no scanner is available", kind.label());
    }
    Ok(scanned)
}

/// The kind of a file on disk: magic bytes from its start; text must be UTF-8 without NUL and with lines of at most LINE_MAX.
pub fn inspect(path: &Path) -> Result<Kind> {
    let mut head = Vec::with_capacity(4096);
    std::fs::File::open(path)?.take(4096).read_to_end(&mut head)?;
    let k = classify(&head);
    if matches!(k, Kind::Executable | Kind::Container | Kind::Data) {
        return Ok(k);
    }
    let mut r = BufReader::with_capacity(1 << 20, std::fs::File::open(path)?);
    let mut line = Vec::new();
    loop {
        match next_line(&mut r, &mut line)? {
            Line::End => return Ok(Kind::Text),
            Line::Text(_) => {}
            Line::Binary => return Ok(Kind::Unknown),
        }
    }
}

/// Longest line still treated as text. Longer lines make a file binary, so reading lines never needs more memory than this.
const LINE_MAX: usize = 1 << 20;

enum Line<'a> {
    Text(&'a str),
    Binary,
    End,
}

fn next_line<'a>(r: &mut impl BufRead, line: &'a mut Vec<u8>) -> Result<Line<'a>> {
    line.clear();
    if r.take(LINE_MAX as u64 + 1).read_until(b'\n', line)? == 0 {
        return Ok(Line::End);
    }
    if line.len() > LINE_MAX || line.contains(&0) {
        return Ok(Line::Binary);
    }
    Ok(std::str::from_utf8(line).map_or(Line::Binary, Line::Text))
}

/// Collects text lines into blocks of about BLOCK bytes, cut only where no guard pattern can span the cut:
/// never inside a private key block, and never where a `key = value` pair could continue on the next line.
#[derive(Default)]
struct Blocks {
    block: String,
    open: bool,
    continues: bool,
    /// A block had to be cut at an unsafe place, because the text never offered a safe one.
    forced: bool,
}

impl Blocks {
    fn push(&mut self, s: &str) -> Option<String> {
        let t = s.trim();
        let mut done = None;
        let safe = !t.is_empty() && !self.open && !self.continues && !t.starts_with([':', '=']);
        if (self.block.len() >= BLOCK && safe) || self.block.len() >= 2 * BLOCK {
            self.forced |= !safe;
            done = Some(std::mem::take(&mut self.block));
        }
        if !t.is_empty() {
            self.continues = t.ends_with([':', '=']);
            // Only private-key markers count, and the last one on the line wins.
            for (i, _) in s.match_indices("PRIVATE KEY-----") {
                if let Some(j) = s[..i].rfind("-----") {
                    let tag = &s[j + 5..i];
                    if tag.starts_with("BEGIN ") {
                        self.open = true;
                    } else if tag.starts_with("END ") {
                        self.open = false;
                    }
                }
            }
        }
        self.block.push_str(s);
        done
    }

    fn finish(&mut self) -> Option<String> {
        Some(std::mem::take(&mut self.block)).filter(|b| !b.is_empty())
    }
}

/// Hands a text file to `f` in blocks (see `Blocks`). Returns true if a block had to be cut at an unsafe place.
pub fn text_blocks(path: &Path, f: impl FnMut(&str) -> Result<()>) -> Result<bool> {
    text_blocks_in(BufReader::with_capacity(1 << 20, std::fs::File::open(path)?), f)
}

/// `text_blocks` over any reader, such as one object of a `git cat-file --batch` stream.
pub fn text_blocks_in(mut r: impl BufRead, mut f: impl FnMut(&str) -> Result<()>) -> Result<bool> {
    let (mut line, mut b) = (Vec::new(), Blocks::default());
    loop {
        match next_line(&mut r, &mut line)? {
            Line::Text(s) => {
                if let Some(block) = b.push(s) {
                    f(&block)?;
                }
            }
            Line::Binary => bail!("not a text file"),
            Line::End => {
                if let Some(block) = b.finish() {
                    f(&block)?;
                }
                return Ok(b.forced);
            }
        }
    }
}

pub struct Prepared {
    pub hash: String,
    pub kind: Kind,
    /// What the guard found, for text.
    pub hits: Vec<&'static str>,
    /// The text could only be checked with an unsafe block cut.
    pub uncertain: bool,
    /// For text: a private copy of exactly the checked bytes, to be sent instead of the original.
    pub snapshot: Option<PathBuf>,
}

/// One pass over the first `size` bytes of a file to be sent: hashes them, finds the kind, and for text checks every
/// block with `find` while writing a private copy to `snap`. The bytes checked are then exactly the bytes sent.
pub fn prepare(path: &Path, size: u64, snap: &Path, find: impl Fn(&str) -> Vec<&'static str>) -> Result<Prepared> {
    let mut r = BufReader::with_capacity(1 << 20, std::fs::File::open(path)?.take(size));
    let start = r.fill_buf()?;
    let start = &start[..start.len().min(4096)];
    if !matches!(classify(start), Kind::Executable | Kind::Container | Kind::Data)
        && let Some(be) = utf16(start)
    {
        return prepare_utf16(r, size, snap, be, find);
    }
    let mut h = Blake2s256::new();
    let (mut head, mut line, mut total) = (Vec::with_capacity(4096), Vec::new(), 0u64);
    let mut out = Some(std::io::BufWriter::new(crate::config::open_private_append(snap)?));
    let (mut blocks, mut hits) = (Blocks::default(), Vec::<&'static str>::new());
    let note = |hits: &mut Vec<&'static str>, b: &str| {
        for k in find(b) {
            if !hits.contains(&k) {
                hits.push(k);
            }
        }
    };
    loop {
        let n = if out.is_some() {
            line.clear();
            (&mut r).take(LINE_MAX as u64 + 1).read_until(b'\n', &mut line)?
        } else {
            line.resize(1 << 20, 0);
            let n = r.read(&mut line)?;
            line.truncate(n);
            n
        };
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&line);
        if head.len() < 4096 {
            head.extend_from_slice(&line[..n.min(4096 - head.len())]);
        }
        if let Some(o) = out.as_mut() {
            match std::str::from_utf8(&line) {
                Ok(s) if line.len() <= LINE_MAX && !line.contains(&0) => {
                    if let Some(b) = blocks.push(s) {
                        note(&mut hits, &b);
                    }
                    o.write_all(&line)?;
                }
                _ => out = None,
            }
        }
    }
    if total != size {
        bail!("the file changed while it was being read");
    }
    let magic = classify(&head);
    let text = out.is_some() && !matches!(magic, Kind::Executable | Kind::Container | Kind::Data);
    let kind = if text { Kind::Text } else if matches!(magic, Kind::Executable | Kind::Container | Kind::Data) { magic } else { Kind::Unknown };
    let snapshot = match out.take() {
        Some(mut o) if text => {
            if let Some(b) = blocks.finish() {
                note(&mut hits, &b);
            }
            o.flush()?;
            Some(snap.to_path_buf())
        }
        _ => {
            let _ = std::fs::remove_file(snap);
            None
        }
    };
    Ok(Prepared { hash: HEXLOWER.encode(&h.finalize()), kind, hits, uncertain: blocks.forced, snapshot })
}

/// `prepare` for UTF-16 text: the decoded text is checked, the original bytes are hashed and copied. Text that does
/// not decode to something checkable is refused, not sent as binary.
fn prepare_utf16(r: impl Read, size: u64, snap: &Path, be: bool, find: impl Fn(&str) -> Vec<&'static str>) -> Result<Prepared> {
    let mut tee = Tee { inner: r, hash: Blake2s256::new(), out: std::io::BufWriter::new(crate::config::open_private_append(snap)?), total: 0 };
    let mut hits = Vec::<&'static str>::new();
    let checked = text_blocks_in(BufReader::new(Utf16::new(&mut tee, be)), |b| {
        for k in find(b) {
            if !hits.contains(&k) {
                hits.push(k);
            }
        }
        Ok(())
    });
    let uncertain = match checked {
        Ok(forced) => forced,
        Err(e) if e.downcast_ref::<std::io::Error>().is_some() => return Err(e),
        Err(_) => bail!("refused: this UTF-16 text file could not be checked for secrets"),
    };
    if tee.total != size {
        bail!("the file changed while it was being read");
    }
    tee.out.flush()?;
    Ok(Prepared { hash: HEXLOWER.encode(&tee.hash.finalize()), kind: Kind::Text, hits, uncertain, snapshot: Some(snap.to_path_buf()) })
}

pub fn hash_file(path: &Path) -> Result<String> {
    let mut r = std::fs::File::open(path)?;
    let mut h = Blake2s256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(HEXLOWER.encode(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// Masks a received text file in place with `clean`; returns what was masked. The file is rewritten only if something was.
pub fn clean_text_file(path: &Path, clean: impl Fn(&str) -> (String, Vec<&'static str>)) -> Result<Vec<&'static str>> {
    // Partials are named without an extension, so this name can never be another transfer's file.
    let tmp = path.with_extension("cleaning");
    let mut out = std::io::BufWriter::new(std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?);
    let mut hits: Vec<&'static str> = vec![];
    let res = text_blocks(path, |b| {
        let (c, h) = clean(b);
        for k in h {
            if !hits.contains(&k) {
                hits.push(k);
            }
        }
        out.write_all(c.as_bytes())?;
        Ok(())
    })
    // A text that cannot be cut safely could hide a secret from the masking; refuse it.
    .and_then(|forced| if forced { Err(anyhow::anyhow!("blocked: this text file could not be checked reliably")) } else { Ok(()) })
    .and_then(|_| Ok(out.flush()?));
    drop(out);
    if res.is_err() || hits.is_empty() {
        let _ = std::fs::remove_file(&tmp);
        res?;
        return Ok(hits);
    }
    std::fs::rename(&tmp, path)?;
    Ok(hits)
}

/// Stops the stored file from being executed or trusted by the desktop.
pub fn quarantine(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        let mut ads = path.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        std::fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n")?;
    }
    Ok(())
}

/// `quarantine` for every file below `dir`; on Linux and macOS its folders become owner-only too.
pub fn quarantine_tree(dir: &Path) -> Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let t = e.file_type()?;
        if t.is_dir() {
            quarantine_tree(&e.path())?;
        } else if t.is_file() {
            quarantine(&e.path())?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_content_not_names() {
        assert_eq!(classify(b"MZ\x90\0"), Kind::Executable);
        assert_eq!(classify(b"\x7fELF\x02"), Kind::Executable);
        assert_eq!(classify(b"%PDF-1.7"), Kind::Container);
        assert_eq!(classify(b"PK\x03\x04rest"), Kind::Container);
        assert_eq!(classify(b"\x89HDF\r\n\x1a\nxx"), Kind::Data);
        assert_eq!(classify("#!/bin/sh\necho hi ü\n".as_bytes()), Kind::Text);
        assert_eq!(classify(b""), Kind::Text);
        assert_eq!(classify(b"\x00\x01\x02\xff"), Kind::Unknown);
    }

    #[test]
    fn utf16_text_is_decoded() {
        let le: Vec<u8> = "key = AKIA\u{1F600}\n".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let be: Vec<u8> = "\u{FEFF}ok\n".encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
        assert_eq!((utf16(&le[..20]), utf16(&be), utf16(b"plain text"), utf16(b"\x00\x01\x00\x00")), (Some(false), Some(true), None, None));
        let mut out = String::new();
        // One byte at a time, so a surrogate pair is always split across reads.
        Utf16::new(OneByte(&le), false).read_to_string(&mut out).unwrap();
        assert_eq!(out, "key = AKIA\u{1F600}\n");
        out.clear();
        Utf16::new(&be[..], true).read_to_string(&mut out).unwrap();
        assert_eq!(out, "\u{FEFF}ok\n");
    }

    struct OneByte<'a>(&'a [u8]);
    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(1).min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn names_cannot_escape_or_run() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("..\\..\\x.txt"), "x.txt");
        assert_eq!(safe_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_name("run me.bat"), "run_me.bat.txt");
        assert_eq!(safe_name("evil.PS1"), "evil.PS1.txt");
        assert_eq!(safe_name("..."), "file");
        assert_eq!(safe_name("résumé\u{202e}fdp.exe"), "r_sum__fdp.exe.txt");
        assert_eq!(safe_name("results.h5"), "results.h5");
        assert_eq!(safe_name("helper.py"), "helper.py.txt");
        assert_eq!(safe_name("setup.pyw"), "setup.pyw.txt");
    }

    #[test]
    fn refuses_credentials() {
        for p in ["/home/u/.ssh/config", "C:\\Users\\u\\.aws\\credentials", "proj/.env", "proj/.env.local", "proj/prod.env", "proj/.envrc", "infra/terraform.tfstate", "k/id_ed25519", "a/server.pem", "/u/.config/gh/hosts.yml"] {
            assert!(sensitive(Path::new(p)), "{p}");
        }
        for p in ["proj/src/main.rs", "proj/data/run.h5", "proj/environment.yml", "proj/keys.md"] {
            assert!(!sensitive(Path::new(p)), "{p}");
        }
    }

    #[tokio::test]
    async fn screening_fails_closed_without_scanner() {
        let cfg = FilesCfg { scanner: vec!["off".into()], ..FilesCfg::default() };
        let p = Path::new("unused");
        assert!(screen(p, Kind::Executable, &cfg).await.is_err());
        assert!(screen(p, Kind::Container, &cfg).await.is_err());
        assert_eq!(screen(p, Kind::Text, &cfg).await.unwrap(), None);
        let strict = FilesCfg { require_scan: true, ..cfg };
        assert!(screen(p, Kind::Text, &strict).await.is_err());
    }

    #[test]
    fn large_files_are_checked_in_blocks() {
        let dir = std::env::temp_dir().join(format!("agentcourier-files-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Text larger than two blocks, with a key block right at the first cut.
        let p = dir.join("big.txt");
        let mut s = String::new();
        while s.len() < BLOCK - 40 {
            s.push_str("line ü with text\n");
        }
        s.push_str("-----BEGIN PRIVATE KEY-----\n");
        for _ in 0..1000 {
            s.push_str("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n");
        }
        s.push_str("-----END PRIVATE KEY-----\nmail jane.doe@example.org\n");
        while s.len() < 2 * BLOCK + 1000 {
            s.push_str("more text\n");
        }
        std::fs::write(&p, &s).unwrap();
        assert_eq!(inspect(&p).unwrap(), Kind::Text);
        let mut total = 0;
        text_blocks(&p, |b| {
            assert!(!b.contains("-----BEGIN") || b.contains("-----END"), "key block split");
            total += b.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(total, s.len());
        let g = crate::safety::guard::Guard::new(crate::config::GuardCfg::default());
        let hits = clean_text_file(&p, |b| g.clean(b)).unwrap();
        assert!(hits.contains(&"private_key") && hits.contains(&"email"), "{hits:?}");
        let out = std::fs::read_to_string(&p).unwrap();
        assert!(!out.contains("MIIEvQ") && !out.contains("jane.doe"));
        assert_eq!(hash_file(&p).unwrap(), HEXLOWER.encode(&Blake2s256::digest(out.as_bytes())));
        // A NUL byte far beyond the first 4 KiB still makes it binary.
        let b = dir.join("bin.dat");
        std::fs::write(&b, [s.as_bytes(), b"\0"].concat()).unwrap();
        assert_eq!(inspect(&b).unwrap(), Kind::Unknown);
        // A huge file without line breaks is binary, read with bounded memory.
        let flat = dir.join("flat.txt");
        std::fs::write(&flat, vec![b'a'; 3 * LINE_MAX]).unwrap();
        assert_eq!(inspect(&flat).unwrap(), Kind::Unknown);
        // A key = value pair across the point where a block would be cut is still found.
        let kv = dir.join("kv.txt");
        let mut t = "x,1,2\n".repeat(BLOCK / 6);
        t.push_str("password\n=hunter22secret\n");
        t.push_str(&"y,3,4\n".repeat(BLOCK / 6));
        std::fs::write(&kv, &t).unwrap();
        let mut found = vec![];
        assert!(!text_blocks(&kv, |b| {
            found.extend(g.redact(b).1);
            Ok(())
        })
        .unwrap());
        assert!(found.contains(&"secret"), "{found:?}");
        // One pass: the copy to be sent is exactly the checked bytes, and the hash covers exactly them.
        let snap = dir.join("snap");
        let p2 = prepare(&kv, t.len() as u64, &snap, |b| g.redact(b).1).unwrap();
        assert_eq!((p2.kind, p2.uncertain), (Kind::Text, false));
        assert!(p2.hits.contains(&"secret"));
        assert_eq!(std::fs::read(&snap).unwrap(), t.as_bytes());
        assert_eq!(p2.hash, HEXLOWER.encode(&Blake2s256::digest(t.as_bytes())));
        let p3 = prepare(&flat, 3 * LINE_MAX as u64, &dir.join("snap2"), |b| g.redact(b).1).unwrap();
        assert!(p3.kind == Kind::Unknown && p3.snapshot.is_none() && !dir.join("snap2").exists());
        // Only blank lines: blocks stay bounded, and the unsafe cut is reported.
        let blank = dir.join("blank.txt");
        std::fs::write(&blank, vec![b'\n'; 2 * BLOCK + BLOCK / 2]).unwrap();
        let mut biggest = 0;
        assert!(text_blocks(&blank, |b| {
            biggest = biggest.max(b.len());
            Ok(())
        })
        .unwrap());
        assert!(biggest <= 2 * BLOCK + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
