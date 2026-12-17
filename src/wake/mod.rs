//! Waking agents that are not running when a message arrives for them.
//! Rules decide who may wake which agent and how often; the woken agent gets a fixed
//! read-and-reply prompt. Message text never reaches it through argv or env:
//! it reads its messages with courier_inbox.

mod history;
mod presets;
mod prompt;
mod rules;
mod runner;

pub use history::{History, Running};
pub use presets::{Ctx, Launch, SERVER, TOOLS, agent_dir, launch};
pub use prompt::prompt;
pub use rules::{Client, DEPTH_MAX, Decision, Trigger, WakeHistory, WakeLimits, WakeRule, decide, find_on_path, retry_after, validate};
pub use runner::{Cause, KEEP_LOGS, Outcome, Run, Runner};
