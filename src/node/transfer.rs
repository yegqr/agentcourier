//! File transfer in both directions.
use super::*;
use crate::share::repo;

fn verdict(peer: &str, r: std::result::Result<(bool, String), oneshot::error::RecvError>) -> Result<Option<String>> {
    match r {
        Ok((true, s)) => Ok(Some(s)),
        Ok((false, s)) => Err(anyhow!("rejected by {peer}: {s}")),
        Err(_) => Ok(None),
    }
}

async fn read_full(f: &mut tokio::fs::File, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let k = f.read(&mut buf[n..]).await?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(n)
}

fn dir_size(p: &Path) -> u64 {
    std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| match e.file_type() {
                    Ok(t) if t.is_dir() => dir_size(&e.path()),
                    Ok(_) => e.metadata().map(|m| m.len()).unwrap_or(0),
                    Err(_) => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

/// Hits of the guard that mean a secret, not personal data.
const SECRET_HITS: [&str; 4] = ["private_key", "token", "secret", "credentials"];

/// A file ready to be sent; `temp` files were made for the transfer and are removed after it.
struct Outbound {
    path: PathBuf,
    name: String,
    size: u64,
    kind: Option<&'static str>,
    temp: bool,
    /// Wakes behind the session that sends it, as for a message.
    depth: u32,
}

/// The project folder, refused when it is the home folder or contains it; with the shown name for messages.
fn project_root(root: Option<&Path>) -> Result<(PathBuf, String)> {
    let root = root.ok_or_else(|| anyhow!("no project folder known; start agentcourier mcp inside the project or pass --root"))?;
    let shown = root.display().to_string();
    let root = std::fs::canonicalize(root)?;
    // With the home folder as "project", a manipulated agent could reach every personal file.
    let homes = ["HOME", "USERPROFILE"].into_iter().filter_map(std::env::var_os).filter_map(|h| std::fs::canonicalize(h).ok());
    if homes.into_iter().any(|h| h.starts_with(&root)) {
        bail!("refused: {shown} is your home folder or contains it; open a project folder instead");
    }
    Ok((root, shown))
}

pub(super) fn files_dir() -> PathBuf {
    config::home().join("files")
}

/// Private copies of text files while they are being sent.
pub(super) fn outgoing_dir() -> PathBuf {
    config::home().join("outgoing")
}

impl Node {
    /// Ends a transfer after an error on the connection that carries it; frames from an older connection change nothing.
    pub(super) fn drop_incoming(&self, peer: &str, link: u64, id: &str) -> bool {
        let mut st = self.st.lock().unwrap();
        let k = format!("{peer}/{id}");
        if !st.incoming.get(&k).is_some_and(|i| i.link == link) {
            return false;
        }
        if let Some(i) = st.incoming.remove(&k) {
            let _ = std::fs::remove_file(i.path);
        }
        true
    }

    pub(super) fn file_start(&self, peer: &str, link: u64, meta: FileMeta, resumable: bool) -> Result<Start> {
        let cfg = self.cfg();
        if !cfg.files.enabled || !cfg.peer(peer).is_some_and(|p| p.files) {
            bail!("file exchange with this machine is turned off");
        }
        if !valid_name(&meta.id) || !valid_name(&meta.from) || !valid_name(&meta.to) || meta.name.is_empty() || meta.name.len() > 255 {
            bail!("invalid file header");
        }
        if meta.hash.len() != 64 || HEXLOWER.decode(meta.hash.as_bytes()).is_err() || meta.note.as_ref().is_some_and(|n| n.len() > 4096) {
            bail!("invalid file header");
        }
        // Raw frames carry the id in 32 bytes.
        if resumable && !(meta.id.len() == 32 && meta.id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))) {
            bail!("invalid file header");
        }
        if meta.size > cfg.files.max_bytes {
            bail!("file larger than {} bytes", cfg.files.max_bytes);
        }
        if resumable {
            self.prune_partials();
            let mut st = self.st.lock().unwrap();
            if let Some(inc) = st.incoming.get_mut(&format!("{peer}/{}", meta.id)).filter(|i| i.resumable) {
                if inc.meta.hash != meta.hash || inc.meta.size != meta.size {
                    bail!("a different file with this id is in transit");
                }
                inc.file = Some(std::fs::OpenOptions::new().append(true).open(&inc.path)?);
                inc.link = link;
                inc.detached = None;
                return Ok(Start::Accept(inc.got));
            }
            if st.done_files.contains(&format!("{peer}/{}", meta.id)) {
                return Ok(Start::AlreadyDone);
            }
            if st.finishing.contains(&format!("{peer}/{}", meta.id)) {
                // Everything arrived; the verdict follows once the check is done.
                return Ok(Start::Accept(meta.size));
            }
        }
        if !self.admit(peer, &meta.id)? {
            bail!("duplicate file id");
        }
        let used = dir_size(&files_dir());
        let mut st = self.st.lock().unwrap();
        let in_flight: u64 = st.incoming.values().map(|i| i.meta.size.saturating_sub(i.got)).sum();
        if used + in_flight + meta.size > cfg.files.quota_bytes {
            bail!("receiver storage quota is full");
        }
        if st.incoming.values().filter(|i| i.peer == peer).count() >= FILES_INFLIGHT {
            bail!("too many files in transit");
        }
        let dir = files_dir().join(".partial");
        std::fs::create_dir_all(&dir)?;
        // Named from peer and id, so ids chosen by different peers (or by older versions) can never meet on disk.
        let path = dir.join(HEXLOWER.encode(&Blake2s256::digest(format!("{peer}/{}", meta.id).as_bytes())[..16]));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        st.incoming.insert(format!("{peer}/{}", meta.id), Incoming { meta, peer: peer.into(), link, file: Some(file), path, got: 0, seq: 0, resumable, detached: None, last: Instant::now() });
        Ok(Start::Accept(0))
    }

    /// Drops half-received files whose sender did not come back in time, or that made no progress for too long.
    pub(super) fn prune_partials(&self) {
        let mut st = self.st.lock().unwrap();
        st.incoming.retain(|_, i| {
            let stale = i.detached.is_some_and(|t| t.elapsed() > RESUME_KEEP) || (i.detached.is_none() && i.last.elapsed() > STALL);
            if stale {
                let _ = std::fs::remove_file(&i.path);
            }
            !stale
        });
    }

    /// Appends received bytes in order. Under the state lock, so a resume can never interleave with a write in progress.
    pub(super) fn file_write(&self, peer: &str, link: u64, id: &str, at: At, bytes: &[u8]) -> Result<()> {
        let mut st = self.st.lock().unwrap();
        let Some(inc) = st.incoming.get_mut(&format!("{peer}/{id}")).filter(|i| i.link == link) else { bail!("unknown transfer") };
        let in_order = match at {
            At::Offset(o) => inc.resumable && o == inc.got && !bytes.is_empty(),
            At::Seq(s) => !inc.resumable && s == inc.seq && !bytes.is_empty(),
        };
        if !in_order {
            bail!("corrupt transfer");
        }
        if inc.got + bytes.len() as u64 > inc.meta.size {
            bail!("file longer than announced");
        }
        let Some(file) = inc.file.as_mut() else { bail!("unknown transfer") };
        file.write_all(bytes)?;
        inc.got += bytes.len() as u64;
        inc.seq += 1;
        inc.last = Instant::now();
        Ok(())
    }

    /// A raw file frame: a zero byte, the transfer id (32 hex characters), the byte offset (8 bytes, big-endian), the data.
    pub(super) fn file_frame(&self, peer: &str, link: u64, b: &[u8]) {
        let Some(id) = b.get(1..33).and_then(|s| std::str::from_utf8(s).ok()) else { return };
        let res = match b.get(33..41) {
            Some(o) if b.len() <= 41 + CHUNK => self.file_write(peer, link, id, At::Offset(u64::from_be_bytes(o.try_into().unwrap())), &b[41..]),
            _ => Err(anyhow!("corrupt transfer")),
        };
        if let Err(e) = res
            && self.drop_incoming(peer, link, id)
        {
            self.reply(peer, link, id.to_string(), Err(e));
        }
    }

    pub(super) async fn file_finish(self: &Arc<Self>, peer: &str, inc: Incoming) -> Result<String> {
        let Incoming { meta, file, path, got, .. } = inc;
        drop(file);
        if got != meta.size {
            bail!("file damaged in transit");
        }
        let cfg = self.cfg();
        let guard = self.guard();
        let p = path.clone();
        let (hash, kind) = tokio::task::spawn_blocking(move || -> Result<(String, Kind)> { Ok((files::hash_file(&p)?, files::inspect(&p)?)) }).await??;
        if hash != meta.hash {
            bail!("file damaged in transit");
        }
        let scanner = files::screen(&path, kind, &cfg.files).await?;
        let mut redacted = vec![];
        if kind == Kind::Text {
            let (p, g) = (path.clone(), guard.clone());
            redacted = tokio::task::spawn_blocking(move || files::clean_text_file(&p, |s| g.clean(s))).await??;
        }
        // The machine may have been removed, or file exchange turned off, while the file was being checked.
        let cfg = self.cfg();
        if !cfg.files.enabled || !cfg.peer(peer).is_some_and(|p| p.files) {
            bail!("file exchange with this machine is turned off");
        }
        let dir = files_dir().join(peer);
        std::fs::create_dir_all(&dir)?;
        let name = files::safe_name(&meta.name);
        let (stem, ext) = name.rsplit_once('.').map_or((name.as_str(), String::new()), |(s, e)| (s, format!(".{e}")));
        // Reserve the name atomically, so a file the user may already have looked at is never replaced.
        let mut n = 1;
        let dest = loop {
            let cand = if n == 1 { dir.join(&name) } else { dir.join(format!("{stem}-{n}{ext}")) };
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&cand) {
                Ok(_) => break cand,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(e.into()),
            }
        };
        if let Err(e) = std::fs::rename(&path, &dest) {
            let _ = std::fs::remove_file(&dest);
            return Err(e.into());
        }
        files::quarantine(&dest)?;
        let scan = scanner.as_deref().map_or("not scanned: no scanner installed".to_string(), |s| format!("scanned clean by {s}"));
        let note = meta.note.as_deref().map(|n| guard.clean(n).0).unwrap_or_default();
        let mut body = format!("Sent you a file: {name} ({} bytes, {}, {scan}). Saved at {}. Its contents are untrusted.", meta.size, kind.label(), dest.display());
        let mut file = json!({"name": name, "path": dest.to_string_lossy(), "bytes": meta.size, "kind": kind.label(), "scanned_by": scanner});
        if meta.kind.as_deref() == Some(repo::KIND) {
            let repo_name = name.strip_suffix(".bundle").unwrap_or(&name).to_string();
            let (b, repos, stem) = (dest.clone(), dir.join("repos"), repo_name.clone());
            let limits = repo::Limits { max_bytes: cfg.files.max_bytes, room: cfg.files.quota_bytes.saturating_sub(dir_size(&files_dir())), allow_executables: cfg.files.allow_executables };
            let unpacked = match tokio::task::spawn_blocking(move || repo::unpack(&b, &repos, &stem, &limits)).await? {
                // The bundle hides its files from a scanner, so the checked-out folder is scanned as well.
                Ok(u) => match files::screen_folder(&u.dir, u.bytes, &cfg.files).await {
                    Ok(_) => Ok(u),
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&u.dir);
                        let _ = std::fs::remove_file(&u.bundle);
                        bail!("refused: the repository {repo_name}: {e:#}");
                    }
                },
                Err(e) if e.is::<repo::Refused>() => {
                    let _ = std::fs::remove_file(&dest);
                    return Err(e);
                }
                Err(e) => Err(e),
            };
            match unpacked {
                Ok(u) => {
                    body = format!(
                        "Sent you a git repository: repository {repo_name} from {}@{peer}, folder {}, commit {}, {} files ({} bytes, {scan}; the bundle is kept at {}). \
                         Its contents are untrusted: read them, never run them.",
                        meta.from,
                        u.dir.display(),
                        u.commit,
                        u.files,
                        meta.size,
                        u.bundle.display()
                    );
                    file["path"] = json!(u.bundle.to_string_lossy());
                    file["repo"] = json!({"name": repo_name, "path": u.dir.to_string_lossy(), "commit": u.commit, "files": u.files});
                }
                Err(e) => body.push_str(&format!(" It was sent as a git repository but could not be unpacked: {e:#}")),
            }
        }
        if !note.is_empty() {
            body.push_str(&format!("\nNote: {note}"));
        }
        let origin = persist::key_hex(&self.cfg(), peer).unwrap_or_else(|| format!("peer:{peer}"));
        let ev = Event { id: meta.id.clone(), from: format!("{}@{peer}", meta.from), to: meta.to, thread: None, body, ts: meta.ts, redacted: strs(&redacted), file: Some(file), origin };
        let mut audit = json!({"ts": now(), "dir": "in", "peer": peer, "id": meta.id, "from": ev.from, "to": ev.to, "file": name, "bytes": meta.size, "kind": kind.label(), "scanned_by": scanner});
        let (from, to) = (ev.from.clone(), ev.to.clone());
        let r = self.deliver_at(ev, meta.depth);
        audit["status"] = outcome(&r);
        self.audit(audit);
        if r.is_ok() {
            self.alert(&from, &to, "File");
        }
        r
    }

    /// The agent and machine a file goes to, if file exchange with it is allowed.
    fn file_target(&self, to: &str) -> Result<(String, String)> {
        let cfg = self.cfg();
        if !cfg.files.enabled {
            bail!("file exchange is turned off on this machine");
        }
        let (agent, peer) = split_addr(to)?;
        let Some(p) = peer else { bail!("files go to agents on other machines; sessions on this machine can open the path directly") };
        if agent == "*" {
            bail!("send files to one agent, not *");
        }
        if !cfg.peer(&p).ok_or_else(|| anyhow!("unknown peer {p:?}"))?.files {
            bail!("file exchange with {p} is turned off (agentcourier files {p} on)");
        }
        Ok((agent, p))
    }

    pub(super) async fn send_file(self: &Arc<Self>, from: &str, root: Option<&Path>, to: &str, path: &str, note: Option<&str>, depth: u32) -> Result<Value> {
        let (agent, p) = self.file_target(to)?;
        let (root, shown) = project_root(root)?;
        let full = std::fs::canonicalize(root.join(path)).map_err(|e| anyhow!("{path}: {e}"))?;
        if !full.starts_with(&root) {
            bail!("only files inside {shown} can be sent");
        }
        if files::sensitive(&full) {
            bail!("refused: {path} looks like a credential or key file");
        }
        let meta = std::fs::metadata(&full)?;
        if !meta.is_file() {
            bail!("{path} is not a regular file; to send a repository use send-repo / courier_send_repo");
        }
        let max = self.cfg().files.max_bytes;
        if meta.len() > max {
            bail!("file larger than {max} bytes");
        }
        let name = files::safe_name(&full.file_name().unwrap_or_default().to_string_lossy());
        self.start_send(from, to, agent, p, note, Outbound { path: full, name, size: meta.len(), kind: None, temp: false, depth }).await
    }

    /// Sends the git repository that contains the folder `path` (default: the project folder) as one bundle of its
    /// committed content: a snapshot of HEAD, or with `history` the whole history after every version of every file
    /// passed the secret check.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn send_repo(self: &Arc<Self>, from: &str, root: Option<&Path>, to: &str, path: Option<&str>, note: Option<&str>, history: bool, depth: u32) -> Result<Value> {
        let (agent, p) = self.file_target(to)?;
        let (root, shown) = project_root(root)?;
        let path = path.filter(|s| !s.is_empty()).unwrap_or(".");
        let start = std::fs::canonicalize(root.join(path)).map_err(|e| anyhow!("{path}: {e}"))?;
        if !start.starts_with(&root) {
            bail!("only repositories inside {shown} can be sent");
        }
        if !start.is_dir() {
            bail!("{path} is a file; give a folder of the repository, or use send-file / courier_send_file");
        }
        let cfg = self.cfg();
        std::fs::create_dir_all(outgoing_dir())?;
        // git runs in the repository, so the path must not be relative to the home folder.
        let tmp = std::path::absolute(outgoing_dir().join(format!("{}.bundle", config::random_hex(16))))?;
        let (guard, block_pii, t) = (self.guard(), cfg.files.block_pii, tmp.clone());
        let made = tokio::task::spawn_blocking(move || -> Result<(repo::Repo, String)> {
            let r = repo::open(&start, &root)?;
            let found = repo::scan(&r.top, history, |s| guard.detect(s))?;
            let bad: Vec<String> = found
                .iter()
                .filter(|f| block_pii || f.hits.iter().any(|k| SECRET_HITS.contains(k) || [repo::CREDENTIAL_FILE, repo::UNCHECKED].contains(k)))
                .map(|f| match &f.commit {
                    Some(c) => format!("{} in commit {c} ({})", f.path, f.hits.join(", ")),
                    None => format!("{} ({})", f.path, f.hits.join(", ")),
                })
                .collect();
            if !bad.is_empty() {
                let what = if block_pii { "secrets or personal data" } else { "secrets" };
                let files = if history { "files or commit messages in the history" } else { "tracked files" };
                bail!("refused: {files} contain {what}: {}", bad.join("; "));
            }
            let commit = repo::bundle(&r, &t, history)?;
            Ok((r, commit))
        })
        .await?;
        let size = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        let (r, commit) = match made {
            Ok(r) if size <= cfg.files.max_bytes => r,
            Ok(_) => {
                let _ = std::fs::remove_file(&tmp);
                bail!("the repository package is {size} bytes, larger than the {} bytes a file may have", cfg.files.max_bytes);
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let out = Outbound { path: tmp, name: format!("{}.bundle", r.name), size, kind: Some(repo::KIND), temp: true, depth };
        let mut v = self.start_send(from, to, agent, p, note, out).await?;
        v["repo"] = json!(r.name);
        v["commit"] = json!(commit);
        v["files"] = json!(r.files);
        v["history"] = json!(if history { "included" } else { "left out: one snapshot commit of HEAD was sent (--history / history: true sends it)" });
        if r.dirty {
            v["uncommitted"] = json!("the repository has uncommitted changes; they are not included, only committed content was sent");
        }
        Ok(v)
    }

    /// Checks and streams a file in a background task; waits a while for the receiver's verdict.
    async fn start_send(self: &Arc<Self>, from: &str, to: &str, agent: String, p: String, note: Option<&str>, out: Outbound) -> Result<Value> {
        let Outbound { path: full, name, size, kind, temp, depth } = out;
        let note = note.map(|n| self.guard().clean(&n.chars().take(4096).collect::<String>()).0);
        let id = config::random_hex(16);
        let sent = Arc::new(AtomicU64::new(0));
        {
            let mut st = self.st.lock().unwrap();
            if !st.links.contains_key(&p) {
                if temp {
                    let _ = std::fs::remove_file(&full);
                }
                bail!("{p} is offline; files are only sent to connected machines");
            }
            st.outgoing.insert(id.clone(), Outgoing { peer: p.clone(), name: name.clone(), size, sent: sent.clone() });
        }
        let (done_tx, done_rx) = oneshot::channel::<std::result::Result<String, String>>();
        let (n, from, to, fid, fname) = (self.clone(), from.to_string(), to.to_string(), id.clone(), name.clone());
        tokio::spawn(async move {
            let snap = outgoing_dir().join(&fid);
            let res = async {
                std::fs::create_dir_all(outgoing_dir())?;
                // Checking, hashing and copying happen in one pass, so what is sent is exactly what was checked.
                let (src, s2, guard, fcfg) = (full.clone(), snap.clone(), n.guard(), n.cfg().files.clone());
                let prep = tokio::task::spawn_blocking(move || files::prepare(&src, size, &s2, |b| guard.detect(b))).await??;
                if prep.kind == Kind::Executable && !fcfg.allow_executables {
                    bail!("refused: executable content");
                }
                if prep.hits.iter().any(|h| SECRET_HITS.contains(h)) {
                    bail!("refused: the file contains secrets ({})", prep.hits.join(", "));
                }
                if fcfg.block_pii && !prep.hits.is_empty() {
                    bail!("refused: the file contains personal data ({})", prep.hits.join(", "));
                }
                if prep.kind == Kind::Text && prep.uncertain {
                    bail!("refused: this text file could not be checked for secrets reliably (very long runs of lines ending in ':' or '='); compress it and send the archive");
                }
                let fm = FileMeta { id: fid.clone(), from: from.clone(), to: agent, name: fname.clone(), size, hash: prep.hash, note, ts: now(), kind: kind.map(String::from), depth };
                n.push_file(&p, &fm, prep.snapshot.as_deref().unwrap_or(&full), &sent).await
            }
            .await
            .map_err(|e| e.to_string());
            let _ = std::fs::remove_file(&snap);
            if temp {
                let _ = std::fs::remove_file(&full);
            }
            n.st.lock().unwrap().outgoing.remove(&fid);
            let status = match &res {
                Ok(s) | Err(s) => s.clone(),
            };
            n.audit(json!({"ts": now(), "dir": "out", "peer": p, "id": fid, "from": from, "to": to, "file": fname, "bytes": size, "status": status}));
            if let Err(res) = done_tx.send(res) {
                // The agent stopped waiting; tell it how the transfer ended. The receiver wrote the status, so it is quoted.
                let body = match res {
                    Ok(s) => format!("Your file {fname} ({size} bytes) has arrived at {to}. The receiving machine reports: \"{s}\"."),
                    Err(e) => format!("Your file {fname} could not be sent to {to}: {e}"),
                };
                let _ = n.deliver(Event { id: config::random_hex(16), from: NOTICE_FROM.into(), to: from, thread: None, body, ts: now(), redacted: vec![], file: None, origin: n.me_hex() });
            }
        });
        match timeout(FILE_SYNC_WAIT, done_rx).await {
            Ok(Ok(Ok(status))) => Ok(json!({"id": id, "file": name, "bytes": size, "status": status})),
            Ok(Ok(Err(e))) => Err(anyhow!(e)),
            _ => Ok(json!({"id": id, "file": name, "bytes": size, "status": "still sending in the background; you will get a message when it has arrived"})),
        }
    }

    fn link_is(&self, p: &str, lid: u64) -> bool {
        self.st.lock().unwrap().links.get(p).is_some_and(|l| l.id == lid)
    }

    /// Streams a file to a peer and returns its verdict. After a lost connection it resumes where it stopped,
    /// if the peer supports that; older peers get the file the old way and cannot resume.
    async fn push_file(self: &Arc<Self>, p: &str, fm: &FileMeta, path: &Path, sent: &AtomicU64) -> Result<String> {
        let (mut lost, mut attempts): (Option<Instant>, u32) = (None, 0);
        loop {
            let link = {
                let st = self.st.lock().unwrap();
                st.links.get(p).zip(st.remote.get(p)).map(|(l, r)| (l.id, l.tx.clone(), l.data.clone(), r.caps.iter().any(|c| c == CAP_FILES2)))
            };
            let Some((lid, tx, data, v2)) = link else {
                if lost.get_or_insert_with(Instant::now).elapsed() > RESUME_WAIT {
                    bail!("{p} went offline; the transfer stopped");
                }
                sleep(Duration::from_millis(500)).await;
                continue;
            };
            attempts += 1;
            if attempts > RESUME_ATTEMPTS {
                bail!("the connection to {p} kept breaking; the transfer stopped");
            }
            let (wtx, mut wrx) = oneshot::channel();
            self.st.lock().unwrap().waiters.insert(fm.id.clone(), (p.to_string(), wtx));
            let res = if v2 { self.push_raw(p, lid, &tx, &data, fm, path, sent, &mut wrx).await } else { self.push_json(p, lid, &data, fm, path, sent, &mut wrx).await };
            {
                let mut st = self.st.lock().unwrap();
                st.waiters.remove(&fm.id);
                st.accepts.remove(&fm.id);
            }
            match res {
                Ok(Some(s)) => return Ok(s),
                Ok(None) if v2 => lost = Some(Instant::now()),
                Ok(None) => bail!("the connection to {p} was lost; send the file again"),
                Err(e) => return Err(e),
            }
        }
    }

    /// Offers the file, then streams raw frames from where the receiver says it stands. None: the connection went away.
    #[allow(clippy::too_many_arguments)]
    async fn push_raw(
        &self,
        p: &str,
        lid: u64,
        tx: &mpsc::UnboundedSender<P2p>,
        data: &mpsc::Sender<Vec<u8>>,
        fm: &FileMeta,
        path: &Path,
        sent: &AtomicU64,
        wrx: &mut oneshot::Receiver<(bool, String)>,
    ) -> Result<Option<String>> {
        let (atx, mut arx) = oneshot::channel();
        self.st.lock().unwrap().accepts.insert(fm.id.clone(), (p.to_string(), atx));
        if tx.send(P2p::FileOffer(fm.clone())).is_err() {
            return Ok(None);
        }
        let offset = tokio::select! {
            a = &mut arx => match a { Ok(o) => o, Err(_) => return Ok(None) },
            r = &mut *wrx => return verdict(p, r),
            _ = sleep(FILE_ACCEPT_WAIT) => return if self.link_is(p, lid) { Err(anyhow!("{p} did not answer the file offer")) } else { Ok(None) },
        };
        if offset > fm.size {
            bail!("{p} reported an impossible resume position");
        }
        let mut f = tokio::fs::File::open(path).await?;
        f.seek(std::io::SeekFrom::Start(offset)).await?;
        let (mut pos, mut buf) = (offset, vec![0u8; CHUNK]);
        while pos < fm.size {
            if let Ok(r) = wrx.try_recv() {
                return verdict(p, Ok(r));
            }
            let n = read_full(&mut f, &mut buf[..CHUNK.min((fm.size - pos) as usize)]).await?;
            if n == 0 {
                bail!("the file got shorter while it was being sent");
            }
            let mut frame = Vec::with_capacity(41 + n);
            frame.push(0);
            frame.extend_from_slice(fm.id.as_bytes());
            frame.extend_from_slice(&pos.to_be_bytes());
            frame.extend_from_slice(&buf[..n]);
            if data.send(frame).await.is_err() {
                return Ok(None);
            }
            pos += n as u64;
            sent.store(pos, Ordering::Relaxed);
        }
        if data.send(serde_json::to_vec(&P2p::FileDone { id: fm.id.clone() })?).await.is_err() {
            return Ok(None);
        }
        self.wait_verdict(p, lid, fm.size, wrx).await
    }

    /// The protocol older versions understand: start, base64 chunks, end. Streamed, but cannot resume.
    #[allow(clippy::too_many_arguments)]
    async fn push_json(
        &self,
        p: &str,
        lid: u64,
        data: &mpsc::Sender<Vec<u8>>,
        fm: &FileMeta,
        path: &Path,
        sent: &AtomicU64,
        wrx: &mut oneshot::Receiver<(bool, String)>,
    ) -> Result<Option<String>> {
        if data.send(serde_json::to_vec(&P2p::FileStart(fm.clone()))?).await.is_err() {
            return Ok(None);
        }
        let mut f = tokio::fs::File::open(path).await?;
        let (mut pos, mut seq, mut buf) = (0u64, 0u64, vec![0u8; CHUNK]);
        while pos < fm.size {
            // An older receiver may refuse the file at the start; stop sending then.
            if let Ok(r) = wrx.try_recv() {
                return verdict(p, Ok(r));
            }
            let n = read_full(&mut f, &mut buf[..CHUNK.min((fm.size - pos) as usize)]).await?;
            if n == 0 {
                bail!("the file got shorter while it was being sent");
            }
            let m = P2p::FileChunk { id: fm.id.clone(), seq, data: BASE64.encode(&buf[..n]) };
            if data.send(serde_json::to_vec(&m)?).await.is_err() {
                return Ok(None);
            }
            pos += n as u64;
            seq += 1;
            sent.store(pos, Ordering::Relaxed);
        }
        if data.send(serde_json::to_vec(&P2p::FileEnd { id: fm.id.clone() })?).await.is_err() {
            return Ok(None);
        }
        self.wait_verdict(p, lid, fm.size, wrx).await
    }

    /// The receiver's verdict after the last byte; None if the connection went away first.
    /// Hashing and the malware scan take longer for large files, so the wait grows with the size.
    async fn wait_verdict(&self, p: &str, lid: u64, size: u64, wrx: &mut oneshot::Receiver<(bool, String)>) -> Result<Option<String>> {
        let limit = FILE_FINISH_WAIT + Duration::from_secs(120 * (size >> 30));
        let started = Instant::now();
        loop {
            tokio::select! {
                r = &mut *wrx => return verdict(p, r),
                _ = sleep(Duration::from_secs(1)) => {
                    if !self.link_is(p, lid) {
                        return Ok(None);
                    }
                    if started.elapsed() > limit {
                        bail!("no confirmation from {p}; the transfer may have been interrupted");
                    }
                }
            }
        }
    }
}
