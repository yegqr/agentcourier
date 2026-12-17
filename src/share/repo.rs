//! A git repository as one package: scanned and bundled on the sending side, checked and cloned on the receiving side.
use crate::safety::files::{self, Kind};
use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread::JoinHandle;

/// The file header kind that marks a git bundle.
pub const KIND: &str = "git-bundle";

/// git with a clean environment: no GIT_* variables of the caller, no user or system config, no hooks, no prompts.
fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.env_clear();
    for k in ["PATH", "HOME", "TMPDIR", "SystemRoot"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    c.env("LC_ALL", "C").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", null).env("GIT_TERMINAL_PROMPT", "0").env("GIT_OPTIONAL_LOCKS", "0");
    c.current_dir(dir).args(["-c", &format!("core.hooksPath={null}"), "-c", "core.fsmonitor=false"]).stdin(Stdio::null());
    c
}

fn output(mut c: Command, what: &str) -> Result<Vec<u8>> {
    let out = c.output().context("could not run git; is it installed?")?;
    if !out.status.success() {
        bail!("git {what}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(out.stdout)
}

/// Runs git in `dir` and returns its stdout; the error carries git's own message.
fn run<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Result<Vec<u8>> {
    let mut c = git(dir);
    c.args(args);
    output(c, &args[0].as_ref().to_string_lossy())
}

fn text<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Result<String> {
    Ok(String::from_utf8_lossy(&run(dir, args)?).trim().to_string())
}

pub struct Repo {
    pub top: PathBuf,
    pub name: String,
    /// The current branch as a full ref; None when HEAD is detached.
    pub branch: Option<String>,
    pub commit: String,
    pub files: usize,
    /// There are uncommitted or untracked changes, which the package leaves out.
    pub dirty: bool,
}

/// The top folder of the git work tree that contains `path`.
pub fn toplevel(path: &Path) -> Result<PathBuf> {
    let dir = if path.is_dir() { path } else { path.parent().unwrap_or(path) };
    let out = git(dir).args(["rev-parse", "--show-toplevel"]).output().context("could not run git; is it installed?")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("not a git repository") {
            bail!("{} is not inside a git work tree", path.display());
        }
        bail!("git rev-parse: {}", err.trim());
    }
    Ok(std::fs::canonicalize(String::from_utf8_lossy(&out.stdout).trim())?)
}

/// Opens the repository that contains `path`. It must lie inside `root`, so a project folder inside a bigger repository
/// (a home folder under git, say) never sends files from outside the project.
pub fn open(path: &Path, root: &Path) -> Result<Repo> {
    let top = toplevel(path)?;
    let root = std::fs::canonicalize(root)?;
    if !top.starts_with(&root) {
        bail!("the repository at {} reaches above the project folder {}; only a repository inside it can be sent", top.display(), root.display());
    }
    if run(&top, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_err() {
        bail!("the repository at {} has no commits yet", top.display());
    }
    let branch = text(&top, &["symbolic-ref", "--quiet", "HEAD"]).ok();
    let commit = short(&top, "HEAD")?;
    let dirty = !run(&top, &["status", "--porcelain"])?.is_empty();
    let name = files::safe_name(&top.file_name().unwrap_or_default().to_string_lossy());
    Ok(Repo { name, branch, commit, files: tracked(&top)?.len(), dirty, top })
}

/// Blob ids and paths of all files at HEAD. Submodules are skipped: their content is not in the package.
fn tracked(top: &Path) -> Result<Vec<(String, String)>> {
    let list = run(top, &["ls-tree", "-r", "-z", "--full-tree", "HEAD"])?;
    let mut out = vec![];
    for entry in list.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let e = String::from_utf8_lossy(entry);
        let Some((meta, path)) = e.split_once('\t') else { continue };
        if let [_, "blob", oid] = meta.split(' ').collect::<Vec<_>>()[..] {
            out.push((oid.to_string(), path.to_string()));
        }
    }
    Ok(out)
}

/// The short id of `rev`, at a fixed length so sender and receiver print the same id.
fn short(dir: &Path, rev: &str) -> Result<String> {
    text(dir, &["rev-parse", "--short=12", rev])
}

/// Hit for a file named like a credential or key file, whatever it contains.
pub const CREDENTIAL_FILE: &str = "credential file";
/// Hit for text that could only be split at an unsafe place, so a secret could hide across the cut.
pub const UNCHECKED: &str = "could not be checked reliably";

/// A file version that gave hits: its path, the commit that brought it in (history scans only) and the hits.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub path: String,
    pub commit: Option<String>,
    pub hits: Vec<&'static str>,
}

/// Runs `git cat-file ARG` with `ids` fed to its stdin from a thread, so neither side waits on the other.
fn cat_file(top: &Path, arg: &str, ids: String) -> Result<(Child, BufReader<ChildStdout>, JoinHandle<std::io::Result<()>>)> {
    let mut child = git(top).args(["cat-file", arg]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let r = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
    let writer = std::thread::spawn(move || stdin.write_all(ids.as_bytes()));
    Ok((child, r, writer))
}

fn finish(mut child: Child, writer: JoinHandle<std::io::Result<()>>) -> Result<()> {
    writer.join().map_err(|_| anyhow!("git cat-file: writer failed"))??;
    if !child.wait()?.success() {
        bail!("git cat-file failed");
    }
    Ok(())
}

/// Checks the content of every file at HEAD with `find`, or with `history` every version of every file reachable from
/// HEAD; returns the file versions that gave hits. Credential and key files are reported by name whatever they contain.
/// Sizes come first, and every blob is read in blocks, so a large file is never loaded whole.
pub fn scan(top: &Path, history: bool, find: impl Fn(&str) -> Vec<&'static str>) -> Result<Vec<Found>> {
    let objects = if history {
        // "<id> <path>" for trees and blobs; commits have no path and drop out here.
        let list = String::from_utf8_lossy(&run(top, &["rev-list", "--objects", "HEAD"])?).into_owned();
        list.lines().filter_map(|l| l.split_once(' ')).map(|(o, p)| (o.to_string(), p.to_string())).collect()
    } else {
        tracked(top)?
    };
    let (child, mut r, writer) = cat_file(top, "--batch-check", objects.iter().map(|(o, _)| format!("{o}\n")).collect())?;
    let mut blobs = vec![];
    for (oid, path) in objects {
        let mut head = String::new();
        r.read_line(&mut head)?;
        match head.split_whitespace().collect::<Vec<_>>()[..] {
            [_, "blob", size] => blobs.push((oid, path, size.parse::<u64>()?)),
            [_, _, _] => {}
            _ => bail!("git cat-file: unexpected answer {head:?}"),
        }
    }
    finish(child, writer)?;

    let (child, mut r, writer) = cat_file(top, "--batch", blobs.iter().map(|(o, ..)| format!("{o}\n")).collect())?;
    let mut found = vec![];
    for (oid, path, size) in blobs {
        let mut head = String::new();
        r.read_line(&mut head)?;
        if head.trim_end() != format!("{oid} blob {size}") {
            bail!("git cat-file: unexpected answer {head:?}");
        }
        let mut hits = vec![];
        if files::sensitive(Path::new(&path)) {
            hits.push(CREDENTIAL_FILE);
        }
        let mut body = (&mut r).take(size);
        let mut start = vec![];
        (&mut body).take(4096).read_to_end(&mut start)?;
        if !matches!(files::classify(&start), Kind::Executable | Kind::Container | Kind::Data) {
            let utf16 = files::utf16(&start);
            let mut note = |b: &str| {
                for k in find(b) {
                    if !hits.contains(&k) {
                        hits.push(k);
                    }
                }
                Ok(())
            };
            let rest = Cursor::new(start).chain(&mut body);
            let checked = match utf16 {
                Some(be) => files::text_blocks_in(BufReader::new(files::Utf16::new(rest, be)), &mut note),
                None => files::text_blocks_in(Lossy::new(rest), &mut note),
            };
            match checked {
                Ok(true) => hits.push(UNCHECKED),
                Ok(false) => {}
                Err(e) if e.downcast_ref::<std::io::Error>().is_some() => return Err(e),
                // UTF-16 that does not decode to checkable text is refused, not passed as binary.
                Err(_) if utf16.is_some() => hits.push(UNCHECKED),
                // Not text after all: binary content is not searched.
                Err(_) => {}
            }
        }
        std::io::copy(&mut body, &mut std::io::sink())?;
        // Each object ends with a newline.
        r.read_exact(&mut [0])?;
        if !hits.is_empty() {
            // The oldest commit that added or removed this version is the one that brought it in.
            let commit = if history { text(top, &["log", "--reverse", "--format=%h", "--abbrev=12", &format!("--find-object={oid}"), "HEAD"])?.lines().next().map(String::from) } else { None };
            found.push(Found { path, commit, hits });
        }
    }
    finish(child, writer)?;
    if history {
        found.extend(scan_messages(top, &find)?);
    }
    Ok(found)
}

/// Path of a [`Found`] for the message of a commit.
pub const COMMIT_MESSAGE: &str = "commit message";

/// Checks the message of every commit reachable from HEAD, the commits a history package carries. Tags do not travel.
fn scan_messages(top: &Path, find: impl Fn(&str) -> Vec<&'static str>) -> Result<Vec<Found>> {
    let mut child = git(top).args(["log", "-z", "--abbrev=12", "--format=%h%n%B", "HEAD"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut r = BufReader::new(child.stdout.take().unwrap());
    let (mut rec, mut found) = (vec![], vec![]);
    while r.read_until(0, &mut rec)? > 0 {
        let entry = String::from_utf8_lossy(rec.strip_suffix(&[0]).unwrap_or(&rec)).into_owned();
        rec.clear();
        let (commit, message) = entry.split_once('\n').unwrap_or((&entry, ""));
        let hits = find(message);
        if !hits.is_empty() {
            found.push(Found { path: COMMIT_MESSAGE.into(), commit: Some(commit.to_string()), hits });
        }
    }
    if !child.wait()?.success() {
        bail!("git log failed");
    }
    Ok(found)
}

/// Text in a legacy encoding (Latin-1, say) is checked too: each line that is not UTF-8 is passed on with every byte
/// that does not decode as '?', so a line keeps its length and the ASCII a secret is made of stays in place.
/// Lines with NUL bytes pass unchanged, so binary content is still told apart.
struct Lossy<R> {
    inner: R,
    line: Vec<u8>,
    at: usize,
}

impl<R: BufRead> Lossy<R> {
    fn new(inner: R) -> Self {
        Lossy { inner, line: vec![], at: 0 }
    }
}

impl<R: BufRead> Read for Lossy<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Lossy<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.at == self.line.len() {
            self.line.clear();
            self.at = 0;
            // A line longer than this is cut into pieces, each decoded on its own; the checker refuses such lines anyway.
            (&mut self.inner).take(1 << 21).read_until(b'\n', &mut self.line)?;
            if !self.line.contains(&0) && std::str::from_utf8(&self.line).is_err() {
                let mut text = Vec::with_capacity(self.line.len());
                for chunk in self.line.utf8_chunks() {
                    text.extend_from_slice(chunk.valid().as_bytes());
                    text.resize(text.len() + chunk.invalid().len(), b'?');
                }
                self.line = text;
            }
        }
        Ok(&self.line[self.at..])
    }

    fn consume(&mut self, n: usize) {
        self.at += n;
    }
}

/// Writes the package to `out` and returns the short id of the commit it carries.
///
/// By default the package is a snapshot: one commit holding HEAD's files, with no parents, so no earlier version of any
/// file can travel. It is made in a throwaway bare repository next to `out` that borrows the objects of the owner's
/// repository read-only (git alternates) and is deleted afterwards, so the owner's refs, objects and work tree stay
/// untouched. With `history`, HEAD and the current branch go with their whole history; scan them with `history` first.
pub fn bundle(repo: &Repo, out: &Path, history: bool) -> Result<String> {
    if history {
        let mut args: Vec<&OsStr> = vec!["bundle".as_ref(), "create".as_ref(), out.as_os_str(), "HEAD".as_ref()];
        if let Some(b) = &repo.branch {
            args.push(b.as_ref());
        }
        run(&repo.top, &args)?;
        return Ok(repo.commit.clone());
    }
    let tmp = out.with_extension("git");
    let res = snapshot(repo, &tmp, out);
    let _ = std::fs::remove_dir_all(&tmp);
    res
}

fn snapshot(repo: &Repo, tmp: &Path, out: &Path) -> Result<String> {
    let tree = text(&repo.top, &["rev-parse", "HEAD^{tree}"])?;
    let objects = text(&repo.top, &["rev-parse", "--path-format=absolute", "--git-path", "objects"])?;
    std::fs::create_dir_all(tmp)?;
    run(tmp, &["init", "--quiet", "--bare"])?;
    std::fs::write(tmp.join("objects/info/alternates"), format!("{objects}\n"))?;
    let branch = repo.branch.as_deref().and_then(|b| b.strip_prefix("refs/heads/")).unwrap_or("snapshot");
    let mut c = git(tmp);
    c.args(["commit-tree", "--no-gpg-sign", "-m", &format!("Snapshot of {branch} at {}", repo.commit), &tree]);
    for (k, v) in [("NAME", "agentcourier"), ("EMAIL", "agentcourier@localhost")] {
        c.env(format!("GIT_AUTHOR_{k}"), v).env(format!("GIT_COMMITTER_{k}"), v);
    }
    let id = String::from_utf8_lossy(&output(c, "commit-tree")?).trim().to_string();
    let head = format!("refs/heads/{branch}");
    run(tmp, &["update-ref", &head, &id])?;
    run(tmp, &["symbolic-ref", "HEAD", &head])?;
    run(tmp, &[OsStr::new("bundle"), "create".as_ref(), out.as_os_str(), "HEAD".as_ref(), head.as_ref()])?;
    short(tmp, &id)
}

pub struct Unpacked {
    pub dir: PathBuf,
    pub bundle: PathBuf,
    pub commit: String,
    pub files: usize,
    /// The size of all checked-out files together.
    pub bytes: u64,
}

/// What a received repository may hold once checked out.
pub struct Limits {
    /// The largest file this machine accepts; a repository may not unpack to more.
    pub max_bytes: u64,
    /// What is left of the storage quota for received files.
    pub room: u64,
    pub allow_executables: bool,
}

/// Most files a received repository may have.
pub const MAX_FILES: usize = 100_000;

/// A repository this machine does not take: nothing of it is kept, and the sender is told why.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// Checks a cloned repository before its checkout: the size and number of its files at HEAD, and with
/// `allow_executables` off, that no file is a program or marked executable. Returns the file count and total size.
fn check(dir: &Path, limits: &Limits) -> Result<(usize, u64)> {
    // Read as a stream: a few small trees that refer to each other many times can list billions of files.
    let mut child = git(dir).args(["ls-tree", "-r", "-l", "-z", "--full-tree", "HEAD"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut r = BufReader::new(child.stdout.take().unwrap());
    let (mut entry, mut blobs, mut total) = (vec![], vec![], 0u64);
    while r.read_until(0, &mut entry)? > 0 {
        let e = String::from_utf8_lossy(entry.strip_suffix(&[0]).unwrap_or(&entry)).into_owned();
        entry.clear();
        let Some((meta, path)) = e.split_once('\t') else { continue };
        // Submodules (commits) have no content here; symbolic links are checked out as plain files.
        if let [mode, "blob", oid, size] = meta.split_whitespace().collect::<Vec<_>>()[..] {
            total = total.saturating_add(size.parse()?);
            blobs.push((oid.to_string(), path.to_string(), size.parse::<u64>()?, mode == "100755"));
        }
        if blobs.len() > MAX_FILES {
            let _ = child.kill();
            let _ = child.wait();
            bail!(Refused(format!("refused: the repository has more than the {MAX_FILES} files a received repository may have")));
        }
    }
    if !child.wait()?.success() {
        bail!("git ls-tree failed");
    }
    if total > limits.max_bytes {
        bail!(Refused(format!("refused: the repository unpacks to {total} bytes, more than the {} bytes a file may have", limits.max_bytes)));
    }
    if total > limits.room {
        bail!(Refused(format!("refused: the repository unpacks to {total} bytes, more than the {} bytes left in the receiver's storage quota", limits.room)));
    }
    if !limits.allow_executables {
        let (mut child, mut r, writer) = cat_file(dir, "--batch", blobs.iter().map(|(o, ..)| format!("{o}\n")).collect())?;
        for (oid, path, size, exec) in &blobs {
            let mut head = String::new();
            r.read_line(&mut head)?;
            if head.trim_end() != format!("{oid} blob {size}") {
                bail!("git cat-file: unexpected answer {head:?}");
            }
            let mut body = (&mut r).take(*size);
            let mut start = vec![];
            (&mut body).take(4096).read_to_end(&mut start)?;
            if *exec || files::classify(&start) == Kind::Executable {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer.join();
                bail!(Refused(format!("refused: {path} in the repository is a program or marked executable, and this machine does not accept executables")));
            }
            std::io::copy(&mut body, &mut std::io::sink())?;
            r.read_exact(&mut [0])?;
        }
        finish(child, writer)?;
    }
    Ok((blobs.len(), total))
}

/// Reserves `repos/<name>` (or `<name>-2`, ...) as an empty folder whose `.bundle` file name is free too.
fn reserve(repos: &Path, name: &str) -> Result<(PathBuf, PathBuf)> {
    let mut n = 1;
    loop {
        let stem = if n == 1 { name.to_string() } else { format!("{name}-{n}") };
        n += 1;
        let file = repos.join(format!("{stem}.bundle"));
        if file.symlink_metadata().is_ok() {
            continue;
        }
        match std::fs::create_dir(repos.join(&stem)) {
            Ok(()) => return Ok((repos.join(stem), file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// Checks a received bundle and clones it into a new folder under `repos`, then moves the bundle next to it.
/// The content is untrusted: no hooks, no submodules, every object checked, symbolic links checked out as plain files,
/// nothing checked out before [`check`] passed, and every checked-out file owner-only and never executable.
pub fn unpack(bundle: &Path, repos: &Path, name: &str, limits: &Limits) -> Result<Unpacked> {
    // git runs in other folders, and the agent is told where the clone is.
    let (bundle, repos) = (&std::path::absolute(bundle)?, &std::path::absolute(repos)?);
    std::fs::create_dir_all(repos)?;
    let name = match files::safe_name(name).trim_start_matches('.') {
        "" => "repo".to_string(),
        s => s.to_string(),
    };
    let (dir, kept) = reserve(repos, &name)?;
    let res = (|| -> Result<(String, usize, u64)> {
        // `git bundle verify` needs a repository; a throwaway one in the reserved folder does.
        run(&dir, &["init", "--quiet"])?;
        run(&dir, &[OsStr::new("bundle"), "verify".as_ref(), "--quiet".as_ref(), bundle.as_os_str()]).map_err(|e| anyhow!("the bundle is not valid ({e})"))?;
        std::fs::remove_dir_all(dir.join(".git"))?;
        let mut c = git(repos);
        c.args(["-c", "transfer.fsckObjects=true", "clone", "--quiet", "--no-checkout", "--no-recurse-submodules"]);
        // Checked-out files lose their mode bits, so git must not report that as a change.
        c.args(["--config", "core.symlinks=false", "--config", "core.fileMode=false", "--"]).arg(bundle).arg(&dir);
        output(c, "clone")?;
        // The repository's own .gitattributes must not change files on checkout (another encoding, line ends,
        // $Id$, filters): the files written must be the ones checked below. info/attributes overrides them all.
        let info = dir.join(".git/info");
        std::fs::create_dir_all(&info)?;
        std::fs::write(info.join("attributes"), "* -text !eol -ident -filter !working-tree-encoding\n")?;
        // Counted like the sender counts: files at HEAD, submodules left out.
        let (files, bytes) = check(&dir, limits)?;
        run(&dir, &["reset", "--quiet", "--hard", "HEAD"])?;
        files::quarantine_tree(&dir)?;
        Ok((short(&dir, "HEAD")?, files, bytes))
    })();
    let (commit, files, bytes) = match res {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    let bundle = match std::fs::rename(bundle, &kept) {
        Ok(()) => kept,
        Err(_) => bundle.to_path_buf(),
    };
    // origin still names the path the bundle arrived at; point it at where the bundle stays, so `git fetch` works.
    if run(&dir, &[OsStr::new("remote"), "set-url".as_ref(), "origin".as_ref(), bundle.as_os_str()]).is_err() {
        let _ = run(&dir, &["remote", "remove", "origin"]);
    }
    Ok(Unpacked { dir, bundle, commit, files, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("agentcourier-{tag}-{}", crate::config::random_hex(6)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn commit(dir: &Path, files: &[(&str, &str)]) {
        run(dir, &["init", "--quiet"]).unwrap();
        for (p, c) in files {
            let f = dir.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        }
        run(dir, &["add", "-A"]).unwrap();
        run(dir, &["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "one"]).unwrap();
    }

    #[test]
    fn scan_names_files_with_secrets() {
        let d = temp("scan");
        commit(&d, &[("README.md", "hello\n"), ("conf/aws.txt", "key = AKIAQWERTYUIOPASDFGH\n"), ("deploy/id.pem", "x\n"), ("img.bin", "\0AKIAQWERTYUIOPASDFGH")]);
        let find = |s: &str| if s.contains("AKIA") { vec!["token"] } else { vec![] };
        let mut got: Vec<_> = scan(&d, false, find).unwrap().into_iter().map(|f| (f.path, f.hits)).collect();
        got.sort();
        assert_eq!(got, [("conf/aws.txt".to_string(), vec!["token"]), ("deploy/id.pem".to_string(), vec![CREDENTIAL_FILE])]);
        let r = open(&d.join("conf"), &d).unwrap();
        assert_eq!((r.files, r.dirty, r.branch.is_some()), (4, false, true));
        // A large text file is read in blocks; a key near its end is still found.
        let mut big = "line of text\n".repeat(800_000);
        big.push_str("key = AKIAQWERTYUIOPASDFGH\n");
        commit(&d, &[("big.txt", &big)]);
        let got = scan(&d, false, find).unwrap();
        assert!(got.iter().any(|f| f.path == "big.txt" && f.hits == ["token"]), "{got:?}");
        assert_eq!(toplevel(&d.join("conf/aws.txt")).unwrap(), std::fs::canonicalize(&d).unwrap());
        // A project folder below the repository top must not send the whole repository, and says why.
        let e = open(&d.join("conf"), &d.join("conf")).err().unwrap().to_string();
        assert!(e.contains("reaches above the project folder"), "{e}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn folders_outside_a_repository_are_refused() {
        let d = temp("plain");
        let e = open(&d, &d).err().unwrap().to_string();
        assert!(e.contains("not inside a git work tree"), "{e}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn names_never_collide_and_bad_bundles_leave_nothing() {
        let d = temp("names");
        let repos = d.join("repos");
        std::fs::create_dir_all(repos.join("proj")).unwrap();
        std::fs::write(repos.join("proj-2.bundle"), "").unwrap();
        assert_eq!(reserve(&repos, "proj").unwrap().0, repos.join("proj-3"));
        assert_eq!(reserve(&repos, "proj").unwrap().0, repos.join("proj-4"));
        let bad = d.join("bad.bundle");
        std::fs::write(&bad, "# v2 git bundle\nnot really\n").unwrap();
        let limits = Limits { max_bytes: 1 << 30, room: 1 << 30, allow_executables: false };
        assert!(unpack(&bad, &repos, "other", &limits).is_err());
        assert!(!repos.join("other").exists() && bad.exists());
        std::fs::remove_dir_all(d).unwrap();
    }
}
