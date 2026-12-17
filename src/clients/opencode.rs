//! OpenCode: an `mcp` entry in the global config, ~/.config/opencode/opencode.json (or opencode.jsonc).
use super::{Ctx, edit};
use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const BIN: &str = "opencode";

pub fn dir(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from).join("opencode")
}

fn config(home: &Path) -> PathBuf {
    let d = dir(home);
    let jsonc = d.join("opencode.jsonc");
    if jsonc.exists() && !d.join("opencode.json").exists() { jsonc } else { d.join("opencode.json") }
}

pub fn current(home: &Path) -> Option<Vec<String>> {
    edit::command_line(&edit::json_get(&config(home), "mcp")?)
}

pub fn apply(c: &Ctx) -> Result<()> {
    let want = c.argv(false);
    let entry = json!({"type": "local", "command": want, "enabled": true});
    c.json_file(BIN, config(&c.home), "mcp", entry, &want)
}
