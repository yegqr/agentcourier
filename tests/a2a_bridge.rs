//! The A2A bridge against a real node: Agent Card, bearer token, SendMessage, a reply through the CLI, GetTask.
mod common;

use common::{DIR, Node, poll, secs};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Child;

struct Bridge(Child);

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The headers of a well-formed call.
fn auth(token: &str) -> String {
    format!("Authorization: Bearer {token}\r\nA2A-Version: 1.0\r\n")
}

/// One HTTP/1.1 request over a plain socket (`headers`: CRLF-ended lines); returns the status code and the body as JSON (null if empty).
fn http(port: u16, method: &str, path: &str, headers: &str, body: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(secs(60))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, if body.is_empty() { Value::Null } else { serde_json::from_str(body).unwrap() })
}

fn rpc(port: u16, token: &str, method: &str, params: Value) -> Value {
    let (status, v) = http(port, "POST", "/", &auth(token), &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string());
    assert_eq!(status, 200, "{v}");
    v
}

fn send(port: u16, token: &str, skill: &str, text: &str, immediately: bool) -> Value {
    let params = json!({
        "message": {"role": "ROLE_USER", "parts": [{"text": text}], "messageId": format!("m-{text}")},
        "configuration": {"returnImmediately": immediately},
        "metadata": {"skill": skill}
    });
    rpc(port, token, "SendMessage", params)
}

#[test]
fn a2a_client_talks_to_a_local_agent() {
    let n = Node::new("a2a", "a2a", "");
    let [port] = common::free_ports::<1>();
    let _bridge = Bridge(n.spawn(&["a2a", "--listen", &format!("127.0.0.1:{port}"), "--agent", "x", "--agent", "y"]));
    let mut card = Value::Null;
    assert!(
        poll(secs(15), || {
            let ok = TcpStream::connect(("127.0.0.1", port)).is_ok();
            ok && {
                let (st, v) = http(port, "GET", "/.well-known/agent-card.json", "", "");
                card = v;
                st == 200
            }
        }),
        "the bridge did not come up"
    );
    println!("agent card: {}", serde_json::to_string_pretty(&card).unwrap());
    assert_eq!(card["supportedInterfaces"][0]["protocolBinding"], "JSONRPC");
    assert_eq!(card["skills"].as_array().unwrap().iter().map(|s| s["id"].clone()).collect::<Vec<_>>(), [json!("x"), json!("y")]);

    let token = std::fs::read_to_string(Path::new(DIR).join("a2a").join("a2a.token")).unwrap();
    let get = json!({"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": "t"}}).to_string();
    assert_eq!(http(port, "POST", "/", "A2A-Version: 1.0\r\n", &get).0, 401, "a call without a token");
    assert_eq!(http(port, "POST", "/", &auth("wrong"), &get).0, 401, "a call with a wrong token");
    assert_eq!(rpc(port, &token, "GetTask", json!({"id": "t"}))["error"]["code"], -32001);
    let lower = format!("authorization: bearer {token}\r\nA2A-Version: 1.0\r\n");
    assert_eq!(http(port, "POST", "/", &lower, &get).1["error"]["code"], -32001, "the scheme name is case-insensitive");
    let unversioned = format!("Authorization: Bearer {token}\r\n");
    assert_eq!(http(port, "POST", "/", &unversioned, &get).1["error"]["code"], -32009, "no A2A-Version means 0.3");
    assert_eq!(http(port, "POST", "/?A2A-Version=1.0", &unversioned, &get).1["error"]["code"], -32001, "the version as a request parameter");
    assert_eq!(send(port, &token, "z", "hello", true)["error"]["code"], -32602, "an agent not on the card");

    // Non-blocking: the task comes back at once, the agent reads it later and answers on its thread.
    let r = send(port, &token, "x", "what is 2+2?", true);
    let task = &r["result"]["task"];
    let id = task["id"].as_str().unwrap().to_string();
    assert!(["TASK_STATE_SUBMITTED", "TASK_STATE_WORKING"].contains(&task["status"]["state"].as_str().unwrap()), "{r}");
    let got = n.json(&["recv", "--as", "x"]);
    let m = &got["messages"][0];
    assert_eq!((m["from"].as_str(), m["thread"].as_str(), m["body"].as_str()), (Some("a2a"), Some(id.as_str()), Some("what is 2+2?")), "{got}");
    n.json(&["send", "a2a", "4", "--as", "x", "--thread", &id]);
    let mut done = Value::Null;
    assert!(
        poll(secs(10), || {
            done = rpc(port, &token, "GetTask", json!({"id": id}))["result"].clone();
            done["status"]["state"] == "TASK_STATE_COMPLETED"
        }),
        "task stayed {done}"
    );
    println!("completed task: {}", serde_json::to_string_pretty(&done).unwrap());
    assert_eq!(done["artifacts"][0]["parts"][0]["text"], "4");
    assert_eq!(done["history"][1]["role"], "ROLE_AGENT");
    assert_eq!(rpc(port, &token, "CancelTask", json!({"id": id}))["error"]["code"], -32002);

    // Blocking (the default): SendMessage returns once the agent has answered.
    let blocking = std::thread::spawn(move || {
        let token = std::fs::read_to_string(Path::new(DIR).join("a2a").join("a2a.token")).unwrap();
        send(port, &token, "y", "ping", false)
    });
    let got = n.json(&["recv", "--as", "y", "--wait", "10"]);
    let thread = got["messages"][0]["thread"].as_str().unwrap().to_string();
    n.json(&["send", "a2a", "pong", "--as", "y", "--thread", &thread]);
    let r = blocking.join().unwrap();
    assert_eq!(r["result"]["task"]["status"]["state"], "TASK_STATE_COMPLETED", "{r}");
    assert_eq!(r["result"]["task"]["artifacts"][0]["parts"][0]["text"], "pong");
}

#[cfg(unix)]
#[test]
fn a_token_file_other_users_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let n = Node::new("a2a-perm", "a2a", "");
    let f = n.home_dir().join("open.token");
    std::fs::write(&f, "secret").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut c = n.spawn(&["a2a", "--agent", "x", "--token-file", f.to_str().unwrap(), "--listen", "127.0.0.1:0"]);
    let exited = poll(secs(10), || c.try_wait().unwrap().is_some());
    if !exited {
        let _ = c.kill();
    }
    let out = c.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(exited && !out.status.success() && err.contains("chmod 600"), "{err}");
}
