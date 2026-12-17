//! VS Code: a `servers` entry in the user mcp.json.
use super::{Ctx, edit};
use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const BIN: &str = "code";

/// The user settings folder, Code/User.
pub fn dir(home: &Path) -> PathBuf {
    let base = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else if cfg!(windows) {
        std::env::var_os("APPDATA").map_or_else(|| home.join("AppData").join("Roaming"), PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from)
    };
    base.join("Code").join("User")
}

pub fn current(home: &Path) -> Option<Vec<String>> {
    edit::command_line(&edit::json_get(&dir(home).join("mcp.json"), "servers")?)
}

pub fn apply(c: &Ctx) -> Result<()> {
    let want = c.argv(false);
    let entry = json!({"type": "stdio", "command": want[0], "args": want[1..]});
    c.json_file("vscode", dir(&c.home).join("mcp.json"), "servers", entry, &want)
}
