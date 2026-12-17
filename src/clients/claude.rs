//! Claude Code: `claude mcp add --scope user`, which keeps the entry in ~/.claude.json.
use super::{Ctx, NAME, edit, strings};
use anyhow::Result;
use std::path::{Path, PathBuf};

pub const BIN: &str = "claude";

pub fn dir(home: &Path) -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR").map_or_else(|| home.join(".claude"), PathBuf::from)
}

fn config(home: &Path) -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR").map_or_else(|| home.join(".claude.json"), |d| PathBuf::from(d).join(".claude.json"))
}

pub fn current(home: &Path) -> Option<Vec<String>> {
    edit::command_line(&edit::json_get(&config(home), "mcpServers")?)
}

pub fn apply(c: &Ctx) -> Result<()> {
    let want = c.argv(true);
    let mut add = strings(&["mcp", "add", "--scope", "user", NAME, "--"]);
    add.extend(want.iter().cloned());
    c.via_cli(BIN, current(&c.home), &want, &add, &strings(&["mcp", "remove", "--scope", "user", NAME]))?;
    if c.channel && !c.remove {
        println!("claude: channel messages arrive only when Claude Code starts with: claude --dangerously-load-development-channels server:{NAME}");
    }
    Ok(())
}
