//! Cursor: an mcpServers entry in ~/.cursor/mcp.json.
use super::{Ctx, edit};
use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const BIN: &str = "cursor";

pub fn dir(home: &Path) -> PathBuf {
    home.join(".cursor")
}

pub fn current(home: &Path) -> Option<Vec<String>> {
    edit::command_line(&edit::json_get(&dir(home).join("mcp.json"), "mcpServers")?)
}

pub fn apply(c: &Ctx) -> Result<()> {
    let want = c.argv(false);
    let entry = json!({"command": want[0], "args": want[1..]});
    c.json_file(BIN, dir(&c.home).join("mcp.json"), "mcpServers", entry, &want)
}
