//! A2A 1.0 data model (ProtoJSON, camelCase) and the mapping between A2A tasks and courier threads.
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const TASK_NOT_FOUND: i64 = -32001;
pub const TASK_NOT_CANCELABLE: i64 = -32002;
pub const PUSH_NOT_SUPPORTED: i64 = -32003;
pub const UNSUPPORTED: i64 = -32004;
pub const CONTENT_TYPE: i64 = -32005;
pub const NO_EXTENDED_CARD: i64 = -32007;
pub const VERSION: i64 = -32009;
pub const PARSE: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL: i64 = -32603;

#[derive(Debug, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

pub fn err(code: i64, message: impl Into<String>) -> RpcError {
    RpcError { code, message: message.into() }
}

/// The JSON-RPC response for an error; A2A-specific codes carry a google.rpc.ErrorInfo detail.
pub fn error_response(id: &Value, e: &RpcError) -> Value {
    let reason = match e.code {
        TASK_NOT_FOUND => "TASK_NOT_FOUND",
        TASK_NOT_CANCELABLE => "TASK_NOT_CANCELABLE",
        PUSH_NOT_SUPPORTED => "PUSH_NOTIFICATION_NOT_SUPPORTED",
        UNSUPPORTED => "UNSUPPORTED_OPERATION",
        CONTENT_TYPE => "CONTENT_TYPE_NOT_SUPPORTED",
        NO_EXTENDED_CARD => "EXTENDED_AGENT_CARD_NOT_CONFIGURED",
        VERSION => "VERSION_NOT_SUPPORTED",
        _ => "",
    };
    let mut error = json!({"code": e.code, "message": e.message});
    if !reason.is_empty() {
        error["data"] = json!([{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "a2a-protocol.org"}]);
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

/// Spec 3.6: a version is `Major.Minor`, patch numbers do not count. Spec 3.6.2: an empty or
/// missing version means 0.3, and a version this agent does not speak gets VersionNotSupportedError.
pub fn check_version(v: Option<&str>) -> Result<(), RpcError> {
    let v = v.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("0.3");
    let mut n = v.split('.');
    if n.next() == Some("1") && n.next().is_none_or(|minor| minor == "0") {
        return Ok(());
    }
    Err(err(VERSION, format!("A2A version {v} is not supported; this agent speaks 1.0")))
}

/// The public Agent Card: one JSON-RPC interface, each allowed agent as a skill, bearer token required.
pub fn card(agents: &[String], url: &str) -> Value {
    let skills: Vec<Value> = agents
        .iter()
        .map(|a| {
            json!({
                "id": a,
                "name": a,
                "description": format!("Coding agent {a} on this machine. Send it a message; its reply completes the task."),
                "tags": ["agentcourier", "coding-agent"],
            })
        })
        .collect();
    json!({
        "name": "agentcourier",
        "description": "Bridge to local coding agents reached through agentcourier. Choose an agent with \"metadata\": {\"skill\": \"<skill id>\"} on the request or the message (not needed when only one skill is listed).",
        "supportedInterfaces": [{"url": url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "version": env!("CARGO_PKG_VERSION"),
        "capabilities": {"streaming": false, "pushNotifications": false, "extendedAgentCard": false},
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
        "securityRequirements": [{"schemes": {"bearer": {"list": []}}}],
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain"],
        "skills": skills,
    })
}

/// The text an agent receives for a message: text parts as they are, data parts as JSON, joined by blank lines.
pub fn message_text(msg: &Value) -> Result<String, RpcError> {
    let parts = msg["parts"].as_array().filter(|p| !p.is_empty()).ok_or_else(|| err(INVALID_PARAMS, "message.parts needs at least one part"))?;
    let mut out = vec![];
    for p in parts {
        if let Some(t) = p["text"].as_str() {
            out.push(t.to_string());
        } else if let Some(d) = p.get("data") {
            out.push(d.to_string());
        } else {
            return Err(err(CONTENT_TYPE, "only text and data parts are supported"));
        }
    }
    Ok(out.join("\n\n"))
}

/// The agent the request is for: metadata.skill on the request or the message, or the only allowed agent.
pub fn pick_agent(params: &Value, agents: &[String]) -> Result<String, RpcError> {
    let named = params["metadata"]["skill"].as_str().or_else(|| params["message"]["metadata"]["skill"].as_str());
    match named {
        Some(a) if agents.iter().any(|x| x == a) => Ok(a.to_string()),
        Some(a) => Err(err(INVALID_PARAMS, format!("unknown agent {a:?}; the agent card lists the allowed skills"))),
        None if agents.len() == 1 => Ok(agents[0].clone()),
        None => Err(err(INVALID_PARAMS, "several agents are served; name one with \"metadata\": {\"skill\": \"<skill id>\"}")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    Submitted,
    Working,
    Completed,
    Failed,
    Canceled,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Submitted => "TASK_STATE_SUBMITTED",
            State::Working => "TASK_STATE_WORKING",
            State::Completed => "TASK_STATE_COMPLETED",
            State::Failed => "TASK_STATE_FAILED",
            State::Canceled => "TASK_STATE_CANCELED",
        }
    }

    pub fn terminal(self) -> bool {
        matches!(self, State::Completed | State::Failed | State::Canceled)
    }
}

pub struct Task {
    pub id: String,
    pub context_id: String,
    /// The courier agent that works on it; its replies on thread `id` complete the task.
    pub agent: String,
    pub state: State,
    history: Vec<Value>,
    artifacts: Vec<Value>,
    created: Instant,
}

impl Task {
    /// `history_len`: None for all messages, Some(n) for the last n (0 leaves history out).
    pub fn to_json(&self, history_len: Option<usize>) -> Value {
        let mut t = json!({"id": self.id, "contextId": self.context_id, "status": {"state": self.state.name()}});
        if !self.artifacts.is_empty() {
            t["artifacts"] = self.artifacts.clone().into();
        }
        let n = history_len.unwrap_or(usize::MAX).min(self.history.len());
        if n > 0 {
            t["history"] = self.history[self.history.len() - n..].to_vec().into();
        }
        t
    }

    fn message(&self, id: &str, role: &str, parts: Value) -> Value {
        json!({"messageId": id, "contextId": self.context_id, "taskId": self.id, "role": role, "parts": parts})
    }
}

/// Tasks kept in memory: at most `cap` (oldest dropped first), each for at most `ttl`.
pub struct Tasks {
    map: HashMap<String, Task>,
    order: VecDeque<String>,
    cap: usize,
    ttl: Duration,
}

impl Tasks {
    pub fn new(cap: usize, ttl: Duration) -> Tasks {
        Tasks { map: HashMap::new(), order: VecDeque::new(), cap, ttl }
    }

    pub fn get(&self, id: &str) -> Option<&Task> {
        self.map.get(id).filter(|t| t.created.elapsed() <= self.ttl)
    }

    /// A task to change; an expired one counts as gone.
    fn live(&mut self, id: &str) -> Option<&mut Task> {
        let ttl = self.ttl;
        self.map.get_mut(id).filter(|t| t.created.elapsed() <= ttl)
    }

    fn insert(&mut self, t: Task) {
        while let Some(old) = self.order.front() {
            let expired = self.map.get(old).is_none_or(|t| t.created.elapsed() > self.ttl);
            if !expired && self.map.len() < self.cap {
                break;
            }
            self.map.remove(old);
            self.order.pop_front();
        }
        self.order.push_back(t.id.clone());
        self.map.insert(t.id.clone(), t);
    }

    /// Records a SendMessage: a new task, or the next turn of an open one. Returns (task id, agent, text to send).
    pub fn begin(&mut self, params: &Value, agents: &[String], new_id: impl FnOnce() -> String) -> Result<(String, String, String), RpcError> {
        let msg = &params["message"];
        if !msg.is_object() {
            return Err(err(INVALID_PARAMS, "message is required"));
        }
        let Some(mid) = msg["messageId"].as_str().filter(|m| !m.is_empty()) else { return Err(err(INVALID_PARAMS, "message.messageId is required")) };
        let text = message_text(msg)?;
        let ctx = msg["contextId"].as_str().filter(|c| !c.is_empty());
        let id = match msg["taskId"].as_str().filter(|t| !t.is_empty()) {
            Some(tid) => {
                let t = self.get(tid).ok_or_else(|| err(TASK_NOT_FOUND, "Task not found"))?;
                if t.state.terminal() {
                    return Err(err(UNSUPPORTED, "the task is finished; send a new message without taskId"));
                }
                if ctx.is_some_and(|c| c != t.context_id) {
                    return Err(err(INVALID_PARAMS, "message.contextId does not match the task"));
                }
                tid.to_string()
            }
            None => {
                let agent = pick_agent(params, agents)?;
                let id = new_id();
                let context_id = ctx.map_or_else(|| id.clone(), String::from);
                self.insert(Task { id: id.clone(), context_id, agent, state: State::Submitted, history: vec![], artifacts: vec![], created: Instant::now() });
                id
            }
        };
        let t = self.map.get_mut(&id).expect("task present");
        let m = t.message(mid, "ROLE_USER", msg["parts"].clone());
        t.history.push(m);
        Ok((id, t.agent.clone(), text))
    }

    /// The node took the message: delivered to a running agent means working, held or queued means submitted.
    pub fn sent(&mut self, id: &str, delivered: bool) {
        if let Some(t) = self.live(id).filter(|t| !t.state.terminal()) {
            t.state = if delivered { State::Working } else { State::Submitted };
        }
    }

    pub fn fail(&mut self, id: &str) {
        if let Some(t) = self.live(id).filter(|t| !t.state.terminal()) {
            t.state = State::Failed;
        }
    }

    pub fn cancel(&mut self, id: &str) -> Result<Value, RpcError> {
        let t = self.live(id).ok_or_else(|| err(TASK_NOT_FOUND, "Task not found"))?;
        if t.state.terminal() {
            return Err(err(TASK_NOT_CANCELABLE, "Task cannot be canceled"));
        }
        t.state = State::Canceled;
        Ok(t.to_json(None))
    }

    /// A courier message to the bridge: the reply of `from` on thread `thread` completes that agent's open task.
    pub fn reply(&mut self, from: &str, thread: &str, msg_id: &str, body: &str) -> bool {
        let Some(t) = self.live(thread).filter(|t| t.agent == from && !matches!(t.state, State::Canceled | State::Failed)) else { return false };
        let parts = json!([{"text": body}]);
        let m = t.message(msg_id, "ROLE_AGENT", parts.clone());
        t.history.push(m);
        t.artifacts.push(json!({"artifactId": msg_id, "name": format!("reply from {from}"), "parts": parts}));
        t.state = State::Completed;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agents() -> Vec<String> {
        vec!["x".into(), "y".into()]
    }

    fn tasks() -> Tasks {
        Tasks::new(1000, Duration::from_secs(3600))
    }

    /// The request of spec section 6.1 (Basic Task Execution), sent to skill x.
    fn spec_request() -> Value {
        json!({
            "message": {"role": "ROLE_USER", "parts": [{"text": "What is the weather today?"}], "messageId": "msg-uuid"},
            "metadata": {"skill": "x"}
        })
    }

    #[test]
    fn spec_example_maps_to_a_task_and_back() {
        let mut ts = tasks();
        let (id, agent, text) = ts.begin(&spec_request(), &agents(), || "task-uuid".into()).unwrap();
        assert_eq!((id.as_str(), agent.as_str(), text.as_str()), ("task-uuid", "x", "What is the weather today?"));
        ts.sent(&id, true);
        assert_eq!(ts.get(&id).unwrap().to_json(Some(0)), json!({"id": "task-uuid", "contextId": "task-uuid", "status": {"state": "TASK_STATE_WORKING"}}));
        assert!(!ts.reply("y", &id, "r0", "wrong agent"), "only the task's agent completes it");
        assert!(ts.reply("x", &id, "artifact-uuid", "Today will be sunny with a high of 75°F"));
        // Shape of the spec 6.1 response task.
        assert_eq!(
            ts.get(&id).unwrap().to_json(Some(0)),
            json!({
                "id": "task-uuid",
                "contextId": "task-uuid",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "artifact-uuid", "name": "reply from x", "parts": [{"text": "Today will be sunny with a high of 75°F"}]}]
            })
        );
        let h = ts.get(&id).unwrap().to_json(None)["history"].clone();
        assert_eq!(h[0], json!({"messageId": "msg-uuid", "contextId": "task-uuid", "taskId": "task-uuid", "role": "ROLE_USER", "parts": [{"text": "What is the weather today?"}]}));
        assert_eq!(h[1]["role"], "ROLE_AGENT");
        assert_eq!(ts.get(&id).unwrap().to_json(Some(1))["history"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn follow_up_turns_and_errors() {
        let mut ts = tasks();
        let mut req = spec_request();
        req["message"]["contextId"] = "ctx-1".into();
        let (id, ..) = ts.begin(&req, &agents(), || "t1".into()).unwrap();
        assert_eq!(ts.get(&id).unwrap().context_id, "ctx-1");
        let next = json!({"message": {"role": "ROLE_USER", "messageId": "m2", "taskId": "t1", "parts": [{"data": {"a": 1}}]}});
        let (_, agent, text) = ts.begin(&next, &agents(), || unreachable!()).unwrap();
        assert_eq!((agent.as_str(), text.as_str()), ("x", r#"{"a":1}"#));
        let unknown = json!({"message": {"messageId": "m3", "taskId": "nope", "parts": [{"text": "hi"}]}});
        assert_eq!(ts.begin(&unknown, &agents(), || "t2".into()).unwrap_err().code, TASK_NOT_FOUND);
        ts.reply("x", "t1", "r1", "done");
        assert_eq!(ts.begin(&next, &agents(), || "t2".into()).unwrap_err().code, UNSUPPORTED);
        assert_eq!(ts.cancel("t1").unwrap_err().code, TASK_NOT_CANCELABLE);
        let raw = json!({"message": {"messageId": "m4", "parts": [{"raw": "aGk="}]}, "metadata": {"skill": "x"}});
        assert_eq!(ts.begin(&raw, &agents(), || "t3".into()).unwrap_err().code, CONTENT_TYPE);
        let no_id = json!({"message": {"parts": [{"text": "hi"}]}, "metadata": {"skill": "x"}});
        assert_eq!(ts.begin(&no_id, &agents(), || "t4".into()).unwrap_err().code, INVALID_PARAMS);
    }

    #[test]
    fn agent_choice() {
        let p = json!({"message": {"metadata": {"skill": "y"}}});
        assert_eq!(pick_agent(&p, &agents()), Ok("y".into()));
        assert_eq!(pick_agent(&json!({"metadata": {"skill": "z"}}), &agents()).unwrap_err().code, INVALID_PARAMS);
        assert_eq!(pick_agent(&json!({}), &agents()).unwrap_err().code, INVALID_PARAMS);
        assert_eq!(pick_agent(&json!({}), &["x".into()]), Ok("x".into()));
    }

    #[test]
    fn cancel_and_late_reply() {
        let mut ts = tasks();
        let (id, ..) = ts.begin(&spec_request(), &agents(), || "t".into()).unwrap();
        assert_eq!(ts.cancel(&id).unwrap()["status"]["state"], "TASK_STATE_CANCELED");
        assert!(!ts.reply("x", &id, "r", "too late"));
    }

    #[test]
    fn cap_and_ttl_drop_old_tasks() {
        let mut ts = Tasks::new(2, Duration::from_secs(3600));
        for i in 0..3 {
            ts.begin(&spec_request(), &agents(), || format!("t{i}")).unwrap();
        }
        assert!(ts.get("t0").is_none() && ts.get("t1").is_some() && ts.get("t2").is_some());
        let mut ts = Tasks::new(10, Duration::ZERO);
        ts.begin(&spec_request(), &agents(), || "old".into()).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        assert!(ts.get("old").is_none());
        ts.sent("old", true);
        assert_eq!(ts.map["old"].state, State::Submitted, "an expired task does not move on");
        assert!(!ts.reply("x", "old", "r", "late"));
        assert_eq!(ts.cancel("old").unwrap_err().code, TASK_NOT_FOUND);
        ts.begin(&spec_request(), &agents(), || "new".into()).unwrap();
        assert_eq!(ts.map.len(), 1);
    }

    #[test]
    fn card_matches_the_spec_shape() {
        let c = card(&agents(), "http://127.0.0.1:7330/");
        assert_eq!(c["supportedInterfaces"], json!([{"url": "http://127.0.0.1:7330/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]));
        assert_eq!(c["capabilities"], json!({"streaming": false, "pushNotifications": false, "extendedAgentCard": false}));
        assert_eq!(c["securitySchemes"]["bearer"]["httpAuthSecurityScheme"]["scheme"], "Bearer");
        assert_eq!(c["securityRequirements"][0]["schemes"]["bearer"]["list"], json!([]));
        let ids: Vec<&str> = c["skills"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["x", "y"]);
        for k in ["name", "description", "version", "defaultInputModes", "defaultOutputModes"] {
            assert!(!c[k].is_null(), "card lacks {k}");
        }
    }

    #[test]
    fn version_is_major_minor_and_empty_means_0_3() {
        for ok in ["1.0", "1", "1.0.2", " 1.0 "] {
            assert_eq!(check_version(Some(ok)), Ok(()), "{ok}");
        }
        for bad in [None, Some(""), Some("0.3"), Some("1.1"), Some("2.0")] {
            assert_eq!(check_version(bad).unwrap_err().code, VERSION, "{bad:?}");
        }
        assert!(check_version(None).unwrap_err().message.contains("0.3"));
    }

    #[test]
    fn errors_match_the_spec_shape() {
        let e = error_response(&json!(2), &err(TASK_NOT_FOUND, "Task not found"));
        assert_eq!(e["error"]["code"], -32001);
        assert_eq!(e["error"]["data"][0]["@type"], "type.googleapis.com/google.rpc.ErrorInfo");
        assert_eq!(e["error"]["data"][0]["reason"], "TASK_NOT_FOUND");
        assert_eq!(e["error"]["data"][0]["domain"], "a2a-protocol.org");
        let e = error_response(&Value::Null, &err(METHOD_NOT_FOUND, "Method not found"));
        assert_eq!(e, json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32601, "message": "Method not found"}}));
    }
}
