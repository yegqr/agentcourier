//! Gemini CLI: `gemini mcp add --scope user`, or mcpServers in ~/.gemini/settings.json for versions without it.
use super::{Ctx, NAME, edit, has_mcp_add, strings};
use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const BIN: &str = "gemini";

pub fn dir(home: &Path) -> PathBuf {
    home.join(".gemini")
}

pub fn current(home: &Path) -> Option<Vec<String>> {
    let v = edit::json_get(&dir(home).join("settings.json"), "mcpServers")?;
    let mut argv = edit::command_line(&v)?;
    // The CLI path passes the agent name through the environment (see apply).
    if let Some(n) = v["env"]["AGENTCOURIER_NAME"].as_str() {
        argv.extend(["--name".into(), n.into()]);
    }
    Some(argv)
}

pub fn apply(c: &Ctx) -> Result<()> {
    let want = c.argv(false);
    if has_mcp_add(BIN) {
        // gemini swallows flags such as --name that follow the command, so the name goes in as an environment variable.
        let mut add = strings(&["mcp", "add", "--scope", "user", NAME, &c.exe, "mcp"]);
        if let Some(n) = &c.name {
            add.extend(["-e".into(), format!("AGENTCOURIER_NAME={n}")]);
        }
        return c.via_cli(BIN, current(&c.home), &want, &add, &strings(&["mcp", "remove", "--scope", "user", NAME]));
    }
    let entry = json!({"command": want[0], "args": want[1..]});
    c.json_file(BIN, dir(&c.home).join("settings.json"), "mcpServers", entry, &want)
}
