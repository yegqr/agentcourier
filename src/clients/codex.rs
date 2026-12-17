//! Codex CLI: `codex mcp add`, or [mcp_servers.agentcourier] in $CODEX_HOME/config.toml for versions without it.
use super::{Ctx, NAME, edit, has_mcp_add, strings};
use anyhow::Result;
use std::path::{Path, PathBuf};

pub const BIN: &str = "codex";

pub fn dir(home: &Path) -> PathBuf {
    std::env::var_os("CODEX_HOME").map_or_else(|| home.join(".codex"), PathBuf::from)
}

pub fn current(home: &Path) -> Option<Vec<String>> {
    edit::toml_get(&dir(home).join("config.toml"))
}

pub fn apply(c: &Ctx) -> Result<()> {
    let want = c.argv(false);
    if has_mcp_add(BIN) {
        // codex refuses to run while CODEX_HOME does not exist yet.
        let d = c.file(dir(&c.home))?;
        if !c.dry_run && !c.remove {
            std::fs::create_dir_all(&d)?;
        }
        let mut add = strings(&["mcp", "add", NAME, "--"]);
        add.extend(want.iter().cloned());
        return c.via_cli(BIN, current(&c.home), &want, &add, &strings(&["mcp", "remove", NAME]));
    }
    let path = c.file(dir(&c.home).join("config.toml"))?;
    let changed = edit::toml_entry(&path, (!c.remove).then_some(&want[..]), c.dry_run)?;
    c.report(BIN, &path, &want, changed);
    Ok(())
}
