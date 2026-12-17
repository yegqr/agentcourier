//! Wake rules: which agent may be started, by whom, and how often.

use super::prompt::NOTE_MAX;
use crate::config::valid_name;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const HOUR: u64 = 3600;
/// Highest max_depth a rule may set; a message this deep wakes nobody.
pub const DEPTH_MAX: u32 = 10;
const DAY: u64 = 24 * HOUR;
/// Seconds before a message held while runs go on is tried again; when a run ends is not known in advance.
const RUNNING_RECHECK: u64 = 10;

/// Headless client that runs a woken agent.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Client {
    Claude,
    Codex,
    Gemini,
    Opencode,
    Custom,
}

/// One `[[wake_rule]]` table in config.toml.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WakeRule {
    /// Exact agent name this rule wakes.
    pub agent: String,
    pub client: Client,
    /// Absolute project folder the agent runs in.
    pub cwd: PathBuf,
    /// Senders allowed to wake the agent: `agent@peer`, `*@peer`, `agent` (local), `*@local` or `*`.
    /// Empty means nobody.
    #[serde(default)]
    pub from: Vec<String>,
    /// Only for `client = "custom"`: absolute program path, then its arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Absolute path of the client that `wake add` found on its PATH. Unset, or gone since, the client is
    /// looked up on the node's PATH, which a background service may keep short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<PathBuf>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Runs of this agent at the same time.
    #[serde(default = "default_max_running")]
    pub max_running: u32,
    /// Seconds between two starts of this agent.
    #[serde(default = "default_interval")]
    pub min_interval_secs: u64,
    /// Starts of this agent in any 24 hours.
    #[serde(default = "default_runs_per_day")]
    pub max_runs_per_day: u32,
    /// A message that already went through d wakes may wake this agent only while d < max_depth.
    #[serde(default = "default_depth")]
    pub max_depth: u32,
    /// Extra line appended to the prompt (at most 500 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Names of node environment variables the run also gets (for example an API key); all others are cleared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_pass: Vec<String>,
}

fn default_timeout() -> u64 {
    600
}
fn default_max_running() -> u32 {
    1
}
fn default_interval() -> u64 {
    60
}
fn default_runs_per_day() -> u32 {
    50
}
fn default_depth() -> u32 {
    2
}

/// The `[wake_limits]` table: limits across all wake rules.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WakeLimits {
    /// Woken agents running at the same time on this machine.
    pub max_running_total: u32,
    /// Wakes caused by one thread in any hour, across all agents.
    pub max_runs_per_thread_per_hour: u32,
}

impl Default for WakeLimits {
    fn default() -> Self {
        Self { max_running_total: 2, max_runs_per_thread_per_hour: 6 }
    }
}

/// A message waiting for an agent that is not running.
pub struct Trigger<'a> {
    pub to_agent: &'a str,
    /// `agent` for a local sender, `agent@peer` for a remote one.
    pub from: &'a str,
    pub thread: Option<&'a str>,
    /// Wakes behind this message: 0 when a person's own session sent it.
    pub depth: u32,
}

/// What the waker knows about current and past runs. Times are unix seconds.
pub trait WakeHistory {
    fn running(&self, agent: &str) -> u32;
    fn running_total(&self) -> u32;
    fn last_start(&self, agent: &str) -> Option<u64>;
    fn runs_since(&self, agent: &str, t: u64) -> u32;
    fn thread_runs_since(&self, thread: &str, t: u64) -> u32;
}

/// Wake the agent with this rule, or hold the message for a stable reason:
/// no_rule, sender_not_allowed, depth_limit, running, global_running, interval, daily_budget, thread_budget.
#[derive(Debug, PartialEq)]
pub enum Decision<'a> {
    Wake(&'a WakeRule),
    Hold(&'static str),
}

pub fn decide<'a>(rules: &'a [WakeRule], limits: &WakeLimits, t: &Trigger, history: &dyn WakeHistory, now: u64) -> Decision<'a> {
    use Decision::Hold;
    let Some(rule) = rules.iter().find(|r| r.agent == t.to_agent) else { return Hold("no_rule") };
    if !sender_allowed(&rule.from, t.from) {
        return Hold("sender_not_allowed");
    }
    if t.depth >= rule.max_depth {
        return Hold("depth_limit");
    }
    if history.running(&rule.agent) >= rule.max_running {
        return Hold("running");
    }
    if history.running_total() >= limits.max_running_total {
        return Hold("global_running");
    }
    // A start in the future (clock moved back) also holds.
    if history.last_start(&rule.agent).is_some_and(|s| now.saturating_sub(s) < rule.min_interval_secs) {
        return Hold("interval");
    }
    if history.runs_since(&rule.agent, now.saturating_sub(DAY)) >= rule.max_runs_per_day {
        return Hold("daily_budget");
    }
    if let Some(th) = t.thread
        && history.thread_runs_since(th, now.saturating_sub(HOUR)) >= limits.max_runs_per_thread_per_hour
    {
        return Hold("thread_budget");
    }
    Decision::Wake(rule)
}

#[derive(Debug, PartialEq)]
enum Pattern<'a> {
    Anyone,
    AnyLocal,
    AnyOn(&'a str),
    Local(&'a str),
    Remote(&'a str, &'a str),
}

fn parse_pattern(p: &str) -> Option<Pattern<'_>> {
    if p == "*" {
        return Some(Pattern::Anyone);
    }
    let Some((agent, peer)) = p.split_once('@') else { return valid_name(p).then_some(Pattern::Local(p)) };
    if !valid_name(peer) {
        return None;
    }
    match (agent, peer) {
        ("*", "local") => Some(Pattern::AnyLocal),
        ("*", _) => Some(Pattern::AnyOn(peer)),
        // A single local agent is written without "@".
        (_, "local") => None,
        _ => valid_name(agent).then_some(Pattern::Remote(agent, peer)),
    }
}

fn sender_allowed(patterns: &[String], from: &str) -> bool {
    let (agent, peer) = match from.split_once('@') {
        Some((a, p)) => (a, Some(p)),
        None => (from, None),
    };
    if !valid_name(agent) || peer.is_some_and(|p| !valid_name(p)) {
        return false;
    }
    patterns.iter().filter_map(|p| parse_pattern(p)).any(|p| match p {
        Pattern::Anyone => true,
        Pattern::AnyLocal => peer.is_none(),
        Pattern::AnyOn(x) => peer == Some(x),
        Pattern::Local(a) => peer.is_none() && agent == a,
        Pattern::Remote(a, x) => peer == Some(x) && agent == a,
    })
}

fn check_range(errors: &mut Vec<String>, who: &str, name: &str, v: u64, lo: u64, hi: u64) {
    if !(lo..=hi).contains(&v) {
        errors.push(format!("{who}: {name} = {v} must be within {lo}..={hi}"));
    }
}

/// Seconds until a message held for `reason` may be tried again, for the holds that pass by themselves: the start
/// interval and runs in progress. None for the others (depth, budgets, senders), so a held message never spins.
pub fn retry_after(reason: &str, rule: &WakeRule, history: &dyn WakeHistory, now: u64) -> Option<u64> {
    match reason {
        "interval" => {
            let left = history.last_start(&rule.agent).map_or(0, |s| s.saturating_add(rule.min_interval_secs).saturating_sub(now));
            Some(left.clamp(1, rule.min_interval_secs.max(1)))
        }
        "running" | "global_running" => Some(RUNNING_RECHECK),
        _ => None,
    }
}

/// The first executable file named `name` in the folders of `path`.
pub fn find_on_path(name: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path).filter(|d| d.is_absolute()).map(|d| d.join(name)).find(|f| is_executable(f))
}

fn is_executable(f: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    f.is_file()
}

/// Checks rules and limits. Returns (errors, warnings); any error means the config must be refused.
pub fn validate(rules: &[WakeRule], limits: &WakeLimits) -> (Vec<String>, Vec<String>) {
    let mut errors = vec![];
    let mut warnings = vec![];
    for (i, r) in rules.iter().enumerate() {
        let who = format!("wake_rule {:?}", r.agent);
        if !valid_name(&r.agent) {
            errors.push(format!("{who}: invalid agent name"));
        }
        if rules[..i].iter().any(|o| o.agent == r.agent) {
            errors.push(format!("{who}: more than one rule for this agent"));
        }
        if !r.cwd.is_absolute() {
            errors.push(format!("{who}: cwd must be an absolute path"));
        } else if !r.cwd.is_dir() {
            errors.push(format!("{who}: cwd {} is not an existing folder", r.cwd.display()));
        } else if r.client == Client::Gemini && r.cwd.to_string_lossy().contains(',') {
            // gemini splits --include-directories at commas.
            errors.push(format!("{who}: cwd of a gemini rule cannot contain a comma"));
        }
        match (r.client, r.command.first()) {
            (Client::Custom, Some(p)) if Path::new(p).is_absolute() => {}
            (Client::Custom, _) => errors.push(format!("{who}: client custom needs command with an absolute program path first")),
            (_, Some(_)) => errors.push(format!("{who}: command is only allowed with client custom")),
            _ => {}
        }
        match (r.client, &r.program) {
            (_, None) => {}
            (Client::Custom, Some(_)) => errors.push(format!("{who}: program is not used with client custom; set command")),
            (_, Some(p)) if !p.is_absolute() => errors.push(format!("{who}: program must be an absolute path")),
            _ => {}
        }
        check_range(&mut errors, &who, "timeout_secs", r.timeout_secs, 10, 7200);
        check_range(&mut errors, &who, "max_running", r.max_running.into(), 1, 8);
        check_range(&mut errors, &who, "min_interval_secs", r.min_interval_secs, 0, DAY);
        check_range(&mut errors, &who, "max_runs_per_day", r.max_runs_per_day.into(), 1, 1000);
        check_range(&mut errors, &who, "max_depth", r.max_depth.into(), 1, DEPTH_MAX.into());
        if r.note.as_ref().is_some_and(|n| n.chars().count() > NOTE_MAX) {
            errors.push(format!("{who}: note is longer than {NOTE_MAX} characters"));
        }
        for p in &r.from {
            if parse_pattern(p).is_none() {
                errors.push(format!("{who}: bad sender {p:?}; use agent@peer, *@peer, agent, *@local or *"));
            } else if p == "*" {
                warnings.push(format!("{who}: from \"*\" lets any agent on any paired machine wake it"));
            }
        }
        for k in &r.env_pass {
            let ok = !k.is_empty() && !k.starts_with(|c: char| c.is_ascii_digit()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !ok || k.starts_with("AGENTCOURIER_") || ["PATH", "HOME", "USER", "LANG", "TERM"].contains(&k.as_str()) {
                errors.push(format!("{who}: env_pass {k:?} is not a variable name the run may take from the node"));
            }
        }
        if r.from.is_empty() {
            warnings.push(format!("{who}: from is empty, so nobody can wake this agent"));
        }
    }
    let who = "wake_limits";
    check_range(&mut errors, who, "max_running_total", limits.max_running_total.into(), 1, 32);
    check_range(&mut errors, who, "max_runs_per_thread_per_hour", limits.max_runs_per_thread_per_hour.into(), 1, 1000);
    (errors, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::{Hold, Wake};

    const NOW: u64 = 1_800_000_000;

    /// Fake history: agents running now and past starts as (agent, thread, time).
    #[derive(Default)]
    struct Fake {
        running: Vec<&'static str>,
        starts: Vec<(&'static str, Option<&'static str>, u64)>,
    }

    impl WakeHistory for Fake {
        fn running(&self, agent: &str) -> u32 {
            self.running.iter().filter(|a| **a == agent).count() as u32
        }
        fn running_total(&self) -> u32 {
            self.running.len() as u32
        }
        fn last_start(&self, agent: &str) -> Option<u64> {
            self.starts.iter().filter(|s| s.0 == agent).map(|s| s.2).max()
        }
        fn runs_since(&self, agent: &str, t: u64) -> u32 {
            self.starts.iter().filter(|s| s.0 == agent && s.2 >= t).count() as u32
        }
        fn thread_runs_since(&self, thread: &str, t: u64) -> u32 {
            self.starts.iter().filter(|s| s.1 == Some(thread) && s.2 >= t).count() as u32
        }
    }

    fn rule(agent: &str, from: &[&str]) -> WakeRule {
        WakeRule {
            agent: agent.into(),
            client: Client::Claude,
            cwd: std::env::temp_dir(),
            from: from.iter().map(|s| s.to_string()).collect(),
            command: vec![],
            program: None,
            timeout_secs: default_timeout(),
            max_running: default_max_running(),
            min_interval_secs: default_interval(),
            max_runs_per_day: default_runs_per_day(),
            max_depth: default_depth(),
            note: None,
            env_pass: vec![],
        }
    }

    fn trig<'a>(from: &'a str, thread: Option<&'a str>, depth: u32) -> Trigger<'a> {
        Trigger { to_agent: "bot", from, thread, depth }
    }

    /// Whether a message from `from` may wake an agent whose rule allows `patterns`, with empty history.
    fn allows(patterns: &[&str], from: &str) -> bool {
        let rules = [rule("bot", patterns)];
        decide(&rules, &WakeLimits::default(), &trig(from, None, 0), &Fake::default(), NOW) != Hold("sender_not_allowed")
    }

    #[test]
    fn wakes_when_everything_allows() {
        let rules = [rule("other", &["*"]), rule("bot", &["alice@laptop"])];
        let d = decide(&rules, &WakeLimits::default(), &trig("alice@laptop", Some("t1"), 0), &Fake::default(), NOW);
        assert_eq!(d, Wake(&rules[1]));
    }

    #[test]
    fn holds_without_rule() {
        let rules = [rule("other", &["*"])];
        assert_eq!(decide(&rules, &WakeLimits::default(), &trig("a", None, 0), &Fake::default(), NOW), Hold("no_rule"));
        assert_eq!(decide(&[], &WakeLimits::default(), &trig("a", None, 0), &Fake::default(), NOW), Hold("no_rule"));
    }

    #[test]
    fn empty_from_allows_nobody() {
        assert!(!allows(&[], "alice"));
        assert!(!allows(&[], "alice@laptop"));
    }

    #[test]
    fn exact_remote_pattern() {
        let p = ["alice@laptop"];
        assert!(allows(&p, "alice@laptop"));
        assert!(!allows(&p, "bob@laptop"));
        assert!(!allows(&p, "alice@desktop"));
        assert!(!allows(&p, "alice"), "a local agent with the same name is someone else");
    }

    #[test]
    fn any_agent_on_peer_pattern() {
        let p = ["*@laptop"];
        assert!(allows(&p, "alice@laptop"));
        assert!(allows(&p, "bob@laptop"));
        assert!(!allows(&p, "alice@desktop"));
        assert!(!allows(&p, "alice"));
    }

    #[test]
    fn exact_local_pattern() {
        let p = ["alice"];
        assert!(allows(&p, "alice"));
        assert!(!allows(&p, "bob"));
        assert!(!allows(&p, "alice@laptop"), "a remote agent with the same name is someone else");
    }

    #[test]
    fn any_local_pattern() {
        let p = ["*@local"];
        assert!(allows(&p, "alice"));
        assert!(allows(&p, "bob"));
        assert!(!allows(&p, "alice@laptop"));
        assert!(!allows(&p, "alice@local"), "a paired machine named local is still remote");
    }

    #[test]
    fn anyone_pattern() {
        assert!(allows(&["*"], "alice"));
        assert!(allows(&["*"], "alice@laptop"));
        assert!(!allows(&["*"], ""), "a malformed sender is never allowed");
        assert!(!allows(&["*"], "a b@laptop"));
    }

    #[test]
    fn bad_patterns_do_not_parse() {
        for p in ["", "**", "a@", "@p", "a b", "a@b@c", "alice@local", "*@", "*@a b", ".."] {
            assert_eq!(parse_pattern(p), None, "{p:?}");
        }
        assert_eq!(parse_pattern("a@p"), Some(Pattern::Remote("a", "p")));
        assert!(!allows(&["alice@local", "**"], "alice"));
    }

    #[test]
    fn depth_guard_stops_reply_loops() {
        let rules = [rule("bot", &["*"])];
        let l = WakeLimits::default();
        let h = Fake::default();
        assert!(matches!(decide(&rules, &l, &trig("a", None, 1), &h, NOW), Wake(_)));
        assert_eq!(decide(&rules, &l, &trig("a", None, 2), &h, NOW), Hold("depth_limit"));
        assert_eq!(decide(&rules, &l, &trig("a", None, 9), &h, NOW), Hold("depth_limit"));
    }

    #[test]
    fn holds_while_agent_running() {
        let mut rules = [rule("bot", &["*"])];
        let h = Fake { running: vec!["bot"], ..Fake::default() };
        let l = WakeLimits { max_running_total: 5, ..WakeLimits::default() };
        assert_eq!(decide(&rules, &l, &trig("a", None, 0), &h, NOW), Hold("running"));
        rules[0].max_running = 2;
        assert!(matches!(decide(&rules, &l, &trig("a", None, 0), &h, NOW), Wake(_)));
    }

    #[test]
    fn holds_at_global_running_limit() {
        let rules = [rule("bot", &["*"])];
        let h = Fake { running: vec!["x", "y"], ..Fake::default() };
        assert_eq!(decide(&rules, &WakeLimits::default(), &trig("a", None, 0), &h, NOW), Hold("global_running"));
        let l = WakeLimits { max_running_total: 3, ..WakeLimits::default() };
        assert!(matches!(decide(&rules, &l, &trig("a", None, 0), &h, NOW), Wake(_)));
    }

    #[test]
    fn holds_within_min_interval() {
        let rules = [rule("bot", &["*"])];
        let l = WakeLimits::default();
        let recent = Fake { starts: vec![("bot", None, NOW - 59)], ..Fake::default() };
        assert_eq!(decide(&rules, &l, &trig("a", None, 0), &recent, NOW), Hold("interval"));
        let future = Fake { starts: vec![("bot", None, NOW + 100)], ..Fake::default() };
        assert_eq!(decide(&rules, &l, &trig("a", None, 0), &future, NOW), Hold("interval"));
        let old = Fake { starts: vec![("bot", None, NOW - 60), ("other", None, NOW)], ..Fake::default() };
        assert!(matches!(decide(&rules, &l, &trig("a", None, 0), &old, NOW), Wake(_)));
    }

    #[test]
    fn only_holds_that_pass_by_themselves_are_tried_again() {
        let mut r = rule("bot", &["*"]);
        r.min_interval_secs = 60;
        let h = Fake { starts: vec![("bot", None, NOW - 20)], ..Fake::default() };
        assert_eq!(retry_after("interval", &r, &h, NOW), Some(40));
        // A start in the future (the clock went back) waits one interval at most.
        let future = Fake { starts: vec![("bot", None, NOW + 1000)], ..Fake::default() };
        assert_eq!(retry_after("interval", &r, &future, NOW), Some(60));
        assert_eq!(retry_after("running", &r, &h, NOW), Some(RUNNING_RECHECK));
        assert_eq!(retry_after("global_running", &r, &h, NOW), Some(RUNNING_RECHECK));
        for reason in ["no_rule", "sender_not_allowed", "depth_limit", "daily_budget", "thread_budget"] {
            assert_eq!(retry_after(reason, &r, &h, NOW), None, "{reason}");
        }
    }

    #[test]
    fn a_program_must_be_absolute_and_only_for_presets() {
        let l = WakeLimits::default();
        let has = |rules: &[WakeRule], l: &WakeLimits, needle: &str| assert!(validate(rules, l).0.iter().any(|e| e.contains(needle)), "{needle}");
        let mut r = rule("bot", &["*"]);
        r.program = Some("claude".into());
        has(&[r.clone()], &l, "program must be an absolute path");
        r.program = Some("/usr/local/bin/claude".into());
        assert!(validate(&[r.clone()], &l).0.is_empty());
        r.client = Client::Custom;
        r.command = vec!["/opt/bot".into()];
        has(&[r], &l, "program is not used with client custom");
        let old: WakeRule = toml::from_str("agent = \"bot\"\nclient = \"codex\"\ncwd = \"/srv\"\n").unwrap();
        assert_eq!(old.program, None);
    }

    #[test]
    fn holds_when_daily_budget_spent() {
        let mut rules = [rule("bot", &["*"])];
        rules[0].max_runs_per_day = 3;
        let l = WakeLimits::default();
        let mut h = Fake { starts: vec![("bot", None, NOW - 3000), ("bot", None, NOW - 2000), ("bot", None, NOW - 1000)], ..Fake::default() };
        assert_eq!(decide(&rules, &l, &trig("a", None, 0), &h, NOW), Hold("daily_budget"));
        // A run older than 24 hours no longer counts.
        h.starts[0].2 = NOW - DAY - 1;
        assert!(matches!(decide(&rules, &l, &trig("a", None, 0), &h, NOW), Wake(_)));
    }

    #[test]
    fn holds_when_thread_budget_spent() {
        let mut rules = [rule("bot", &["*"])];
        rules[0].min_interval_secs = 0;
        let l = WakeLimits { max_runs_per_thread_per_hour: 2, ..WakeLimits::default() };
        // Runs of other agents in the same thread count too.
        let mut h = Fake { starts: vec![("bot", Some("t1"), NOW - 600), ("peerbot", Some("t1"), NOW - 300)], ..Fake::default() };
        assert_eq!(decide(&rules, &l, &trig("a", Some("t1"), 0), &h, NOW), Hold("thread_budget"));
        assert!(matches!(decide(&rules, &l, &trig("a", Some("t2"), 0), &h, NOW), Wake(_)));
        assert!(matches!(decide(&rules, &l, &trig("a", None, 0), &h, NOW), Wake(_)));
        h.starts[0].2 = NOW - HOUR - 1;
        assert!(matches!(decide(&rules, &l, &trig("a", Some("t1"), 0), &h, NOW), Wake(_)));
    }

    #[test]
    fn validate_accepts_good_rules() {
        let mut custom = rule("runner", &["*@laptop", "alice"]);
        custom.client = Client::Custom;
        custom.command = vec![std::env::current_exe().unwrap().display().to_string(), "--flag".into()];
        let (errors, warnings) = validate(&[rule("bot", &["alice@laptop", "*@local"]), custom], &WakeLimits::default());
        assert!(errors.is_empty(), "{errors:?}");
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn validate_reports_errors() {
        let has = |rules: &[WakeRule], limits: &WakeLimits, needle: &str| {
            let (errors, _) = validate(rules, limits);
            assert!(errors.iter().any(|e| e.contains(needle)), "{needle:?} not in {errors:?}");
        };
        let l = WakeLimits::default();
        let mut r = rule("bot", &["*"]);
        r.cwd = "relative/dir".into();
        has(&[r], &l, "absolute path");
        let mut r = rule("bot", &["*"]);
        r.cwd = std::env::temp_dir().join("agentcourier-no-such-dir-4c1e");
        has(&[r], &l, "not an existing folder");
        let mut r = rule("bot", &["*"]);
        r.client = Client::Custom;
        has(&[r.clone()], &l, "needs command");
        r.command = vec!["my-agent".into()];
        has(&[r], &l, "needs command");
        let mut r = rule("bot", &["*"]);
        r.command = vec!["/bin/true".into()];
        has(&[r], &l, "only allowed with client custom");
        has(&[rule("bot", &["*"]), rule("bot", &["a"])], &l, "more than one rule");
        has(&[rule("bad name", &["*"])], &l, "invalid agent name");
        let mut r = rule("bot", &["*"]);
        r.timeout_secs = 5;
        has(&[r], &l, "timeout_secs = 5");
        let mut r = rule("bot", &["*"]);
        r.max_depth = 0;
        has(&[r], &l, "max_depth = 0");
        let mut r = rule("bot", &["*"]);
        r.max_running = 0;
        has(&[r], &l, "max_running = 0");
        let mut r = rule("bot", &["*"]);
        r.max_runs_per_day = 0;
        has(&[r], &l, "max_runs_per_day = 0");
        has(&[rule("bot", &["alice@local"])], &l, "bad sender");
        let mut r = rule("bot", &["*"]);
        r.note = Some("x".repeat(NOTE_MAX + 1));
        has(&[r.clone()], &l, "note is longer");
        r.note = Some("é".repeat(NOTE_MAX));
        assert!(validate(&[r], &l).0.is_empty(), "the limit counts characters, not bytes");
        has(&[], &WakeLimits { max_running_total: 0, ..l.clone() }, "max_running_total = 0");
        has(&[], &WakeLimits { max_runs_per_thread_per_hour: 0, ..l }, "max_runs_per_thread_per_hour = 0");
    }

    #[test]
    fn validate_warns_about_open_or_closed_rules() {
        let (errors, warnings) = validate(&[rule("bot", &[]), rule("open", &["*"])], &WakeLimits::default());
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("nobody can wake"));
        assert!(warnings[1].contains("any agent on any paired machine"));
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        #[serde(default)]
        wake_limits: WakeLimits,
        #[serde(default)]
        wake_rule: Vec<WakeRule>,
    }

    #[test]
    fn toml_round_trip_with_defaults() {
        let text = r#"
            [wake_limits]
            max_running_total = 3

            [[wake_rule]]
            agent = "reviewer"
            client = "claude"
            cwd = "/srv/project"
            from = ["alice@laptop", "*@local"]

            [[wake_rule]]
            agent = "builder"
            client = "custom"
            cwd = "/srv/other"
            from = ["*"]
            command = ["/usr/local/bin/my-agent", "--read-only"]
            timeout_secs = 120
            note = "Answer in English."
        "#;
        let s: Sample = toml::from_str(text).unwrap();
        assert_eq!(s.wake_limits, WakeLimits { max_running_total: 3, max_runs_per_thread_per_hour: 6 });
        let mut want = rule("reviewer", &["alice@laptop", "*@local"]);
        want.cwd = "/srv/project".into();
        assert_eq!(s.wake_rule[0], want);
        assert_eq!(s.wake_rule[1].client, Client::Custom);
        assert_eq!(s.wake_rule[1].timeout_secs, 120);
        assert_eq!(s.wake_rule[1].max_runs_per_day, 50);
        assert_eq!(s.wake_rule[1].note.as_deref(), Some("Answer in English."));
        let back: Sample = toml::from_str(&toml::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        assert_eq!(toml::from_str::<Sample>("").unwrap(), Sample { wake_limits: WakeLimits::default(), wake_rule: vec![] });
    }

    #[test]
    fn toml_rejects_unknown_fields_and_clients() {
        let base = "[[wake_rule]]\nagent = \"a\"\ncwd = \"/srv\"\n";
        assert!(toml::from_str::<Sample>(&format!("{base}client = \"claude\"\n")).is_ok());
        assert!(toml::from_str::<Sample>(&format!("{base}client = \"cursor\"\n")).is_err());
        assert!(toml::from_str::<Sample>(&format!("{base}client = \"claude\"\nallow_edits = true\n")).is_err());
        assert!(toml::from_str::<Sample>("[wake_limits]\nmax_running = 1\n").is_err());
    }
}
