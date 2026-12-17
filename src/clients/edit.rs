//! Edits of client settings files: only our entry changes, the original is backed up once, the new file replaces it atomically.
use super::NAME;
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const TOML_HEADER: &str = "[mcp_servers.agentcourier]";

fn read(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        r => r.with_context(|| format!("read {}", path.display())),
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

/// Replaces `path` with `text` through a temporary file, after a one-time backup of the original.
fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    let bak = sibling(path, ".agentcourier.bak");
    if path.exists() && !bak.exists() {
        fs::copy(path, &bak).with_context(|| format!("back up {}", path.display()))?;
    }
    let tmp = sibling(path, ".agentcourier.tmp");
    let _ = fs::remove_file(&tmp);
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&tmp)?.write_all(text.as_bytes()).with_context(|| format!("write {}", tmp.display()))?;
    if let Ok(m) = fs::metadata(path) {
        fs::set_permissions(&tmp, m.permissions())?;
    }
    fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
}

/// Our entry under `parent` in a JSON file, if present.
pub fn json_get(path: &Path, parent: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(&read(path).ok()?).ok()?;
    v.get(parent)?.get(NAME).cloned()
}

/// Command line of an entry: `command` (a string or, for OpenCode, an array) followed by `args`.
pub fn command_line(v: &Value) -> Option<Vec<String>> {
    let strs = |a: &Value| a.as_array()?.iter().map(|s| s.as_str().map(String::from)).collect::<Option<Vec<_>>>();
    let mut argv = match &v["command"] {
        Value::String(s) => vec![s.clone()],
        c => strs(c)?,
    };
    if let Some(a) = v.get("args") {
        argv.extend(strs(a)?);
    }
    (!argv.is_empty()).then_some(argv)
}

/// Sets `parent.agentcourier` to `entry` (or removes it when None) and keeps every other key.
/// Returns whether the file changed (with `dry_run`: would change). A file that is not plain JSON is refused.
pub fn json_entry(path: &Path, parent: &str, entry: Option<&Value>, dry_run: bool) -> Result<bool> {
    let text = read(path)?;
    let mut root = if text.trim().is_empty() { Value::Object(Map::new()) } else { serde_json::from_str(&text).unwrap_or(Value::Null) };
    let by_hand = || match entry {
        Some(e) => format!("add this inside \"{parent}\" by hand:\n  \"{NAME}\": {}", serde_json::to_string_pretty(e).unwrap_or_default()),
        None => format!("remove \"{NAME}\" from \"{parent}\" by hand"),
    };
    let Some(obj) = root.as_object_mut() else {
        bail!("{} is not plain JSON (comments?), so it was left as it is; {}", path.display(), by_hand());
    };
    let changed = match entry {
        Some(e) => {
            let Some(p) = obj.entry(parent).or_insert_with(|| Value::Object(Map::new())).as_object_mut() else {
                bail!("\"{parent}\" in {} is not an object, so it was left as it is; {}", path.display(), by_hand());
            };
            if p.get(NAME) == Some(e) {
                false
            } else {
                p.insert(NAME.into(), e.clone());
                true
            }
        }
        None => obj.get_mut(parent).and_then(Value::as_object_mut).is_some_and(|p| p.remove(NAME).is_some()),
    };
    if changed && !dry_run {
        write(path, &(serde_json::to_string_pretty(&root)? + "\n"))?;
    }
    Ok(changed)
}

fn toml_argv(t: &toml::Table) -> Option<Vec<String>> {
    let e = t.get("mcp_servers")?.get(NAME)?;
    let mut argv = vec![e.get("command")?.as_str()?.to_string()];
    for a in e.get("args").and_then(toml::Value::as_array).into_iter().flatten() {
        argv.push(a.as_str()?.to_string());
    }
    Some(argv)
}

/// Command line of [mcp_servers.agentcourier] in a Codex config.toml.
pub fn toml_get(path: &Path) -> Option<Vec<String>> {
    toml_argv(&read(path).ok()?.parse().ok()?)
}

/// Sets [mcp_servers.agentcourier] to `argv` (or removes it when None) by editing the text, so comments and
/// other sections stay as they are. Returns whether the file changed (with `dry_run`: would change).
pub fn toml_entry(path: &Path, argv: Option<&[String]>, dry_run: bool) -> Result<bool> {
    let text = read(path)?;
    let old: toml::Table = text.parse().with_context(|| format!("{} is not valid TOML", path.display()))?;
    if toml_argv(&old).as_deref() == argv {
        return Ok(false);
    }
    let block = argv.map(|a| {
        let args = toml::Value::Array(a[1..].iter().map(|s| toml::Value::from(s.as_str())).collect());
        format!("{TOML_HEADER}\ncommand = {}\nargs = {args}", toml::Value::from(a[0].as_str()))
    });
    let lines: Vec<&str> = text.lines().collect();
    let header = |l: &&str| l.trim_start().starts_with('[');
    let (before, after) = match lines.iter().position(|l| l.trim() == TOML_HEADER) {
        // Our own subtables (e.g. .env) stay on update and go on removal.
        Some(s) => {
            let ours = |l: &&str| argv.is_none() && l.trim_start().starts_with("[mcp_servers.agentcourier.");
            let end = lines[s + 1..].iter().position(|l| header(l) && !ours(l)).map_or(lines.len(), |i| s + 1 + i);
            (lines[..s].join("\n"), lines[end..].join("\n"))
        }
        None => (text.clone(), String::new()),
    };
    let parts = [before.trim_end().to_string(), block.clone().unwrap_or_default(), after.trim_end().to_string()];
    let new = parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join("\n\n") + "\n";
    let check = new.parse::<toml::Table>().ok().map(|t| toml_argv(&t));
    if check.as_ref().map(Option::as_deref) != Some(argv) {
        match block {
            Some(b) => bail!("{} could not be edited safely, so it was left as it is; add this by hand:\n{b}", path.display()),
            None => bail!("{} could not be edited safely, so it was left as it is; remove {TOML_HEADER} by hand", path.display()),
        }
    }
    if !dry_run {
        write(path, &new)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("agentcourier-edit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn json_set_keep_backup_idempotent_remove() {
        let d = tmp("json");
        let f = d.join("sub").join("mcp.json");
        let e = json!({"command": "/x", "args": ["mcp"]});
        assert!(json_entry(&f, "mcpServers", Some(&e), false).unwrap());
        assert!(!d.join("sub").join("mcp.json.agentcourier.bak").exists(), "nothing to back up for a new file");
        let orig = r#"{"theme": "dark", "mcpServers": {"other": {"command": "y"}}}"#;
        fs::write(&f, orig).unwrap();
        assert!(json_entry(&f, "mcpServers", Some(&e), true).unwrap());
        assert_eq!(fs::read_to_string(&f).unwrap(), orig, "dry run touches nothing");
        assert!(json_entry(&f, "mcpServers", Some(&e), false).unwrap());
        assert_eq!(fs::read_to_string(sibling(&f, ".agentcourier.bak")).unwrap(), orig);
        let v: Value = serde_json::from_str(&fs::read_to_string(&f).unwrap()).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["other"]["command"], "y");
        assert_eq!(command_line(&v["mcpServers"][NAME]).unwrap(), ["/x", "mcp"]);
        let once = fs::read_to_string(&f).unwrap();
        assert!(!json_entry(&f, "mcpServers", Some(&e), false).unwrap());
        assert_eq!(fs::read_to_string(&f).unwrap(), once);
        assert!(json_entry(&f, "mcpServers", None, false).unwrap());
        assert!(json_get(&f, "mcpServers").is_none());
        assert!(!json_entry(&f, "mcpServers", None, false).unwrap());
        assert_eq!(fs::read_to_string(sibling(&f, ".agentcourier.bak")).unwrap(), orig, "the backup is made once");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn json_with_comments_is_refused() {
        let d = tmp("jsonc");
        let f = d.join("opencode.json");
        let orig = "{\n  // mine\n  \"model\": \"x\"\n}\n";
        fs::write(&f, orig).unwrap();
        let err = json_entry(&f, "mcp", Some(&json!({"type": "local"})), false).unwrap_err().to_string();
        assert!(err.contains("by hand") && err.contains("\"type\": \"local\""), "{err}");
        assert_eq!(fs::read_to_string(&f).unwrap(), orig);
        assert!(!sibling(&f, ".agentcourier.bak").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn command_line_reads_both_shapes() {
        assert_eq!(command_line(&json!({"command": ["/x", "mcp"], "type": "local"})).unwrap(), ["/x", "mcp"]);
        assert_eq!(command_line(&json!({"command": "/x"})).unwrap(), ["/x"]);
        assert!(command_line(&json!({"url": "http://h"})).is_none());
    }

    #[test]
    fn toml_set_update_remove_keeps_comments() {
        let d = tmp("toml");
        let f = d.join("config.toml");
        let orig = "# my settings\nmodel = \"o3\"\n\n[profiles.fast]\nmodel = \"mini\" # quick\n";
        fs::write(&f, orig).unwrap();
        let a = ["/x".to_string(), "mcp".into()];
        assert!(toml_entry(&f, Some(&a), true).unwrap());
        assert_eq!(fs::read_to_string(&f).unwrap(), orig, "dry run touches nothing");
        assert!(toml_entry(&f, Some(&a), false).unwrap());
        let s = fs::read_to_string(&f).unwrap();
        assert!(s.starts_with(orig.trim_end()) && s.contains("# quick"), "{s}");
        assert_eq!(toml_get(&f).unwrap(), a);
        assert!(!toml_entry(&f, Some(&a), false).unwrap());
        // An update in the middle of the file keeps what follows it.
        fs::write(&f, format!("{s}\n[later]\nx = 1\n")).unwrap();
        let b = ["/y".to_string(), "mcp".into(), "--name".into(), "n".into()];
        assert!(toml_entry(&f, Some(&b), false).unwrap());
        let s = fs::read_to_string(&f).unwrap();
        assert_eq!(toml_get(&f).unwrap(), b);
        assert!(s.contains("[later]\nx = 1") && s.contains("# my settings"), "{s}");
        assert!(toml_entry(&f, None, false).unwrap());
        assert_eq!(fs::read_to_string(&f).unwrap(), format!("{}\n\n[later]\nx = 1\n", orig.trim_end()));
        assert_eq!(fs::read_to_string(sibling(&f, ".agentcourier.bak")).unwrap(), orig);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn toml_entry_in_another_form_is_refused() {
        let d = tmp("toml-inline");
        let f = d.join("config.toml");
        let orig = "[mcp_servers]\nagentcourier = { command = \"/old\" }\n";
        fs::write(&f, orig).unwrap();
        let err = toml_entry(&f, Some(&["/x".to_string()]), false).unwrap_err().to_string();
        assert!(err.contains("by hand"), "{err}");
        assert_eq!(fs::read_to_string(&f).unwrap(), orig);
        let _ = fs::remove_dir_all(&d);
    }
}
