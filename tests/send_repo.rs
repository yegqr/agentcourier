//! A whole git repository sent from one machine to another as one package.
mod common;

use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// A repository under DIR (the folder commands run in) with `files` committed.
fn repo(tag: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = Path::new(DIR).join(tag);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q"]);
    for (p, c) in files {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, c).unwrap();
    }
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "first commit"]);
    dir
}

fn pair(tag: &str) -> (Node, Node) {
    pair_with(tag, "", "")
}

/// Two trusting nodes whose config.toml get `a` and `b` appended.
fn pair_with(tag: &str, a: &str, b: &str) -> (Node, Node) {
    let a = Node::new(&format!("{tag}-a"), "a", a);
    let b = Node::new(&format!("{tag}-b"), "b", b);
    a.trust(&b, true);
    a.wait_online("b", true);
    (a, b)
}

/// The reason a send is refused: the command's error, or the notice alice gets when the verdict came after it returned.
fn refusal(a: &Node, dir: &Path, args: &[&str]) -> String {
    let out = a.try_run_in(dir, args);
    if !out.status.success() {
        return String::from_utf8_lossy(&out.stderr).into_owned();
    }
    let got = a.recv_until("alice", 1, secs(120));
    assert_eq!(got.len(), 1, "{args:?} was not refused: {}", String::from_utf8_lossy(&out.stdout));
    got[0]["body"].as_str().unwrap().to_string()
}

/// All regular files below `dir`.
fn files_below(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    rd.flatten().flat_map(|e| if e.path().is_dir() { files_below(&e.path()) } else { vec![e.path()] }).collect()
}

#[test]
fn repository_arrives_as_a_cloned_folder() {
    let (a, b) = pair("sr-ok");
    let src = repo("sr-ok-proj", &[("README.md", "committed\n"), ("src/main.rs", "fn main() {}\n"), ("docs/notes.txt", "notes\n")]);
    std::fs::write(src.join("README.md"), "changed but not committed\n").unwrap();

    let r = a.json(&["send-repo", "--as", "alice", "bob@b", "sr-ok-proj", "--note", "the code we talked about"]);
    assert_eq!((r["repo"].as_str(), r["files"].as_u64()), (Some("sr-ok-proj"), Some(3)), "{r}");
    assert!(r["uncommitted"].as_str().is_some_and(|s| s.contains("not included")), "{r}");

    let got = b.recv_until("bob", 1, secs(30));
    assert_eq!(got.len(), 1, "bob got {got:?}; log of b: {}", b.log());
    let body = got[0]["body"].as_str().unwrap();
    let folder = PathBuf::from(got[0]["file"]["repo"]["path"].as_str().unwrap_or_else(|| panic!("no repo folder: {}", got[0])));
    assert!(folder.is_absolute() && folder.ends_with("files/a/repos/sr-ok-proj"), "{}", folder.display());
    for want in ["repository sr-ok-proj from alice@a", &folder.display().to_string(), "3 files", "Note: the code we talked about"] {
        assert!(body.contains(want), "{want:?} missing in {body}");
    }
    assert!(body.contains(r["commit"].as_str().unwrap()), "{body}");
    let source = git(&src, &["rev-parse", "--short=12", "HEAD"]);
    assert!(git(&folder, &["log", "--format=%s"]).trim().ends_with(&format!("at {}", source.trim())));
    assert_eq!(std::fs::read_to_string(folder.join("README.md")).unwrap(), "committed\n");
    assert!(folder.join("src/main.rs").is_file() && folder.with_extension("bundle").is_file());
    // Owner-only and never executable, and git does not see that as a change.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&folder.join("README.md")), mode(&folder.join("src/main.rs")), mode(&folder.join("src")), mode(&folder)), (0o600, 0o600, 0o700, 0o700));
    }
    assert_eq!(git(&folder, &["status", "--porcelain"]), "");

    // Sent again from a subfolder without a path: the whole repository goes and lands next to the first one.
    let out = a.try_run_in(&src.join("src"), &["send-repo", "--as", "alice", "bob@b"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let got = b.recv_until("bob", 1, secs(30));
    assert_eq!(got[0]["file"]["repo"]["path"].as_str().map(|p| p.ends_with("repos/sr-ok-proj-2")), Some(true), "{got:?}");
}

#[test]
fn a_key_removed_before_head_never_leaves_the_machine() {
    let (a, b) = pair("sr-hist");
    let key = "aws_access_key_id = AKIAQWERTYUIOPASDFGH\n";
    let src = repo("sr-hist-proj", &[("README.md", "hello\n"), ("conf/keys.txt", key), ("src/lib.rs", "pub fn f() {}\n")]);
    let leaked = git(&src, &["rev-parse", "--short=12", "HEAD"]).trim().to_string();
    git(&src, &["rm", "-q", "conf/keys.txt"]);
    // A submodule entry: neither side counts it as a file.
    let head = git(&src, &["rev-parse", "HEAD"]);
    git(&src, &["update-index", "--add", "--cacheinfo", &format!("160000,{},vendor/sub", head.trim())]);
    git(&src, &["commit", "-q", "-m", "drop the key"]);

    // With history the old version would travel, so the send is refused, naming the commit and the path.
    let out = a.try_run_in(&src, &["send-repo", "--as", "alice", "bob@b", "--history"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains(&format!("conf/keys.txt in commit {leaked}")), "{err}");

    // send-file does not take a folder, and says what does.
    let out = a.try_run_in(&src, &["send-file", "--as", "alice", "bob@b", "src"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("not a regular file") && err.contains("send-repo"), "{err}");
    assert!(b.recv("bob", 1).is_empty());

    // The default snapshot goes: one commit, and no trace of the key anywhere in what arrived.
    let before = (git(&src, &["for-each-ref"]), git(&src, &["count-objects"]));
    let r = a.json(&["send-repo", "--as", "alice", "bob@b", "sr-hist-proj"]);
    assert_eq!(r["files"].as_u64(), Some(2), "{r}");
    // The snapshot is made outside the owner's repository: no new ref, no new object.
    assert_eq!((git(&src, &["for-each-ref"]), git(&src, &["count-objects"])), before);
    let got = b.recv_until("bob", 1, secs(30));
    assert_eq!(got.len(), 1, "bob got {got:?}; log of b: {}", b.log());
    let folder = PathBuf::from(got[0]["file"]["repo"]["path"].as_str().unwrap_or_else(|| panic!("no repo folder: {}", got[0])));
    assert_eq!(got[0]["file"]["repo"]["files"], r["files"], "{}", got[0]);
    assert!(got[0]["body"].as_str().unwrap().contains("2 files"), "{}", got[0]);
    assert_eq!(git(&folder, &["rev-list", "--all", "--count"]).trim(), "1");
    assert!(!git(&folder, &["log", "-p", "--all"]).contains("AKIA"));
    // Not even unreachable: the package held only the two files of HEAD.
    let kinds = git(&folder, &["cat-file", "--batch-all-objects", "--batch-check=%(objecttype)"]);
    assert_eq!(kinds.lines().filter(|k| *k == "blob").count(), 2, "{kinds}");

    // origin is the kept bundle, so fetching from it works.
    assert_eq!(PathBuf::from(git(&folder, &["remote", "get-url", "origin"]).trim()), folder.with_extension("bundle"));
    git(&folder, &["fetch", "-q", "origin"]);
}

#[test]
fn secrets_and_plain_folders_are_refused() {
    let (a, b) = pair("sr-no");
    repo("sr-no-proj", &[("README.md", "hello\n"), ("deploy/aws.env.txt", "aws_access_key_id = AKIAQWERTYUIOPASDFGH\n")]);
    let out = a.try_run(&["send-repo", "--as", "alice", "bob@b", "sr-no-proj"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("deploy/aws.env.txt") && err.contains("secrets"), "{err}");

    // DIR lies inside this crate's own work tree, so the plain folder goes to the system temp folder.
    let plain = std::env::temp_dir().join(format!("agentcourier-sr-no-plain-{}", std::process::id()));
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("a.txt"), "just a file\n").unwrap();
    let out = a.try_run_in(&plain, &["send-repo", "--as", "alice", "bob@b"]);
    std::fs::remove_dir_all(&plain).unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("not inside a git work tree"), "{err}");

    assert!(b.recv("bob", 1).is_empty());
    assert!(!b.home_dir().join("files/a").exists());
}

#[test]
fn mcp_tool_sends_the_project_repository() {
    let (a, b) = pair("sr-mcp");
    let src = repo("sr-mcp-proj", &[("README.md", "hello\n"), ("lib.rs", "pub fn f() {}\n")]);

    // A file path must not go out as a plain file through the repository tool.
    let r = a.mcp_tool_in("alice", &src, "courier_send_repo", serde_json::json!({"to": "bob@b", "path": "README.md"}));
    assert!(r["isError"] == true && r.to_string().contains("is a file"), "{r}");

    let r = a.mcp_tool_in("alice", &src, "courier_send_repo", serde_json::json!({"to": "bob@b", "note": "via mcp", "history": true}));
    assert!(r["isError"] != true && r.to_string().contains("sr-mcp-proj"), "{r}");
    let got = b.recv_until("bob", 1, secs(30));
    assert_eq!(got.len(), 1, "bob got {got:?}; log of b: {}", b.log());
    let folder = PathBuf::from(got[0]["file"]["repo"]["path"].as_str().unwrap_or_else(|| panic!("no repo folder: {}", got[0])));
    assert!(folder.join("lib.rs").is_file(), "{}", folder.display());
    assert!(git(&folder, &["log", "--oneline"]).contains("first commit"));

    // courier_send_file refuses a folder and names the repository tool.
    let r = a.mcp_tool_in("alice", &src, "courier_send_file", serde_json::json!({"to": "bob@b", "path": "."}));
    assert!(r["isError"] == true && r.to_string().contains("courier_send_repo"), "{r}");
}

#[test]
fn secrets_in_legacy_encoded_text_and_in_commit_messages_are_refused() {
    let (a, b) = pair("sr-enc");
    // Latin-1, not UTF-8: 0xFC and 0xE9 are single bytes that never decode as UTF-8.
    let src = repo("sr-enc-proj", &[("README.md", "hello\n")]);
    std::fs::write(src.join("notes.txt"), b"Schl\xfcssel f\xfcr den Server\ncl\xe9 = AKIAQWERTYUIOPASDFGH\n").unwrap();
    git(&src, &["add", "notes.txt"]);
    git(&src, &["commit", "-q", "-m", "notes"]);
    let out = a.try_run_in(&src, &["send-repo", "--as", "alice", "bob@b"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("notes.txt (token)") && !err.contains("AKIA"), "{err}");

    // A key that only ever was in a commit message travels with the history, not with a snapshot.
    let src = repo("sr-msg-proj", &[("README.md", "hello\n")]);
    git(&src, &["commit", "-q", "--allow-empty", "-m", "deploy\n\nwith AKIAQWERTYUIOPASDFGH as the key"]);
    let leaked = git(&src, &["rev-parse", "--short=12", "HEAD"]).trim().to_string();
    git(&src, &["commit", "-q", "--allow-empty", "-m", "later"]);
    let out = a.try_run_in(&src, &["send-repo", "--as", "alice", "bob@b", "--history"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains(&format!("commit message in commit {leaked} (token)")) && !err.contains("AKIA"), "{err}");
    assert!(b.recv("bob", 1).is_empty());
    let r = a.json(&["send-repo", "--as", "alice", "bob@b", "sr-msg-proj"]);
    assert_eq!(r["files"].as_u64(), Some(1), "{r}");
}

#[test]
fn bombs_programs_and_malware_in_repositories_are_refused_and_leave_nothing() {
    // A fake scanner that finds EVILMARK in any file below the path it is given.
    let (a, b) = pair_with("sr-bomb", "", "[files]\nmax_bytes = 1000000\nscanner = [\"sh\", \"-c\", \"! grep -rq EVILMARK \\\"$0\\\"\", \"{}\"]\n");
    let send = |src: &Path| refusal(&a, src, &["send-repo", "--as", "alice", "bob@b"]);

    // 3 MB of files in a bundle of a few KB.
    let src = repo("sr-bomb-proj", &[("big.txt", &format!("{}\n", "x".repeat(99)).repeat(30_000))]);
    let err = send(&src);
    assert!(err.contains("unpacks to 3000000 bytes") && err.contains("1000000"), "{err}");

    let src = repo("sr-exec-proj", &[("README.md", "hello\n"), ("run.sh", "#!/bin/sh\necho hi\n")]);
    git(&src, &["update-index", "--chmod=+x", "run.sh"]);
    git(&src, &["commit", "-q", "-m", "executable"]);
    let err = send(&src);
    assert!(err.contains("run.sh") && err.contains("does not accept executables"), "{err}");

    let src = repo("sr-elf-proj", &[("README.md", "hello\n"), ("bin/tool", "\x7fELF\x02\x01\x01\0\0\0\0\0")]);
    let err = send(&src);
    assert!(err.contains("bin/tool") && err.contains("does not accept executables"), "{err}");

    // The bundle is compressed, so only a scan of the checked-out folder finds the marker.
    let src = repo("sr-mal-proj", &[("README.md", "hello\n"), ("docs/evil.txt", "EVILMARK\n")]);
    let err = send(&src);
    assert!(err.contains("sr-mal-proj") && err.contains("reported a threat"), "{err}");

    assert!(b.recv("bob", 1).is_empty());
    assert_eq!(files_below(&b.home_dir().join("files")), Vec::<PathBuf>::new());
}

#[test]
fn a_repositorys_own_attributes_do_not_change_checked_out_files() {
    let (a, b) = pair_with("sr-attr", "", "[files]\nmax_bytes = 1000000\n");
    // Commits `files`, then a .gitattributes that would rewrite them on checkout, and checks bob gets them unchanged.
    let send = |tag: &str, files: &[(&str, &str)], attrs: &str| {
        let src = repo(tag, files);
        std::fs::write(src.join(".gitattributes"), attrs).unwrap();
        git(&src, &["add", ".gitattributes"]);
        git(&src, &["commit", "-q", "-m", "attributes"]);
        a.json(&["send-repo", "--as", "alice", "bob@b", tag]);
        let got = b.recv_until("bob", 1, secs(30));
        assert_eq!(got.len(), 1, "bob got {got:?}; log of b: {}", b.log());
        let folder = PathBuf::from(got[0]["file"]["repo"]["path"].as_str().unwrap_or_else(|| panic!("no repo folder: {}", got[0])));
        for (p, c) in files {
            assert!(std::fs::read(folder.join(p)).unwrap() == c.as_bytes(), "{p} changed on checkout");
        }
        assert_eq!(git(&folder, &["status", "--porcelain"]), "");
    };
    // Plain text that UTF-16LE would turn into an ELF program.
    send("sr-attr-elf", &[("bin/tool", "\u{457f}\u{464c}\u{0102}\u{0101} text\n")], "bin/tool working-tree-encoding=UTF-16LE\n");
    // 900000 bytes within max_bytes that CRLF and UTF-32LE would turn into 7200000; $Id$ would grow too.
    let lines = "\n".repeat(900_000);
    send("sr-attr-big", &[("big.txt", &lines), ("id.txt", "$Id$\n")], "big.txt text eol=crlf working-tree-encoding=UTF-32LE\nid.txt ident\n");
}

#[test]
fn secrets_in_utf16_text_are_refused() {
    let (a, _b) = pair("sr-u16");
    let utf16 = |s: &str, bom: bool| -> Vec<u8> { bom.then_some(0xFEFF).into_iter().chain(s.encode_utf16()).flat_map(|u| u.to_le_bytes()).collect() };
    let src = repo("sr-u16-proj", &[("README.md", "hello\n")]);
    std::fs::write(src.join("keys.txt"), utf16("notes\r\naws_access_key_id = AKIAQWERTYUIOPASDFGH\r\n", true)).unwrap();
    std::fs::write(src.join("nobom.txt"), utf16("password = hunter22xyz\n", false)).unwrap();
    git(&src, &["add", "-A"]);
    git(&src, &["commit", "-q", "-m", "utf-16"]);
    let out = a.try_run_in(&src, &["send-repo", "--as", "alice", "bob@b"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("keys.txt (token)") && err.contains("nobom.txt (secret)"), "{err}");
    let out = a.try_run_in(&src, &["send-file", "--as", "alice", "bob@b", "keys.txt"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("contains secrets"), "{err}");
}

#[test]
fn secrets_are_refused_with_masking_turned_off() {
    let (a, b) = pair_with("sr-nored", "[guard]\nredact = false\n", "");
    let src = repo("sr-nored-proj", &[("README.md", "hello\n"), ("conf.txt", "aws_access_key_id = AKIAQWERTYUIOPASDFGH\n")]);
    let out = a.try_run_in(&src, &["send-file", "--as", "alice", "bob@b", "conf.txt"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("contains secrets"), "{err}");
    let out = a.try_run_in(&src, &["send-repo", "--as", "alice", "bob@b"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("conf.txt (token)"), "{err}");
    assert!(b.recv("bob", 1).is_empty());
}
