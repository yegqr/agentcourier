use super::*;
use crate::security::Key;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;

/// Temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("agentcourier-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn msg(id: &str, from: &str, to: &str, ts: i64) -> MsgRow {
    MsgRow {
        origin: "local".into(),
        id: id.into(),
        dir: Dir::Local,
        peer_key: None,
        peer_name: None,
        from_agent: from.into(),
        to_agent: to.into(),
        thread: None,
        body: format!("body of {id}"),
        redacted: vec![],
        file: None,
        depth: 0,
        ts,
        state: State::Queued,
        state_ts: ts,
        status: None,
    }
}

fn ids(rows: &[MsgRow]) -> Vec<&str> {
    rows.iter().map(|m| m.id.as_str()).collect()
}

fn user_version(s: &Store) -> i64 {
    s.conn().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap()
}

#[test]
fn store_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<Store>();
}

#[test]
fn migrations_are_idempotent_and_set_user_version() {
    let s = Store::open_memory().unwrap();
    assert_eq!(user_version(&s), schema::VERSION);
    schema::migrate(&mut s.conn()).unwrap();
    assert_eq!(user_version(&s), schema::VERSION);
    let tables: i64 = s
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('messages', 'events', 'seen', 'known_agents', 'wake_runs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 5);
}

#[test]
fn reopen_keeps_data_and_settings() {
    let dir = TempDir::new("reopen");
    let path = dir.0.join("store.db");
    {
        let s = Store::open(&path).unwrap();
        assert!(s.put_message(&msg("a", "x", "y", 10)).unwrap());
        s.event("start", &json!({"n": 1})).unwrap();
    }
    let s = Store::open(&path).unwrap();
    assert_eq!(user_version(&s), schema::VERSION);
    assert_eq!(s.get_message("local", "a").unwrap().unwrap().body, "body of a");
    assert_eq!(s.events_after(0, None).unwrap().len(), 1);
    let mode: String = s.conn().query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "wal");
    let fk: i64 = s.conn().query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
    assert_eq!(fk, 1);
}

#[test]
fn newer_schema_is_refused() {
    let dir = TempDir::new("newer");
    let path = dir.0.join("store.db");
    Store::open(&path).unwrap().conn().pragma_update(None, "user_version", schema::VERSION + 1).unwrap();
    let err = Store::open(&path).err().unwrap();
    assert!(err.to_string().contains("newer"), "{err}");
}

#[cfg(unix)]
#[test]
fn file_mode_is_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("mode");
    let path = dir.0.join("store.db");
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _s = Store::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let fresh = dir.0.join("fresh.db");
    let _f = Store::open(&fresh).unwrap();
    assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn put_message_round_trips_and_ignores_duplicates() {
    let s = Store::open_memory().unwrap();
    let mut m = msg("a", "alice@bob", "carol", 100);
    m.origin = "ab12".into();
    m.dir = Dir::In;
    m.peer_key = Some("ab12".into());
    m.peer_name = Some("bob".into());
    m.thread = Some("t1".into());
    m.redacted = vec!["api key".into()];
    m.file = Some(json!({"name": "a.txt", "size": 3}));
    m.depth = 2;
    assert!(s.put_message(&m).unwrap());
    let mut dup = m.clone();
    dup.body = "changed".into();
    assert!(!s.put_message(&dup).unwrap());
    assert_eq!(s.get_message("ab12", "a").unwrap(), Some(m.clone()));
    // Same id from another origin is a different message.
    let mut other = m.clone();
    other.origin = "cd34".into();
    assert!(s.put_message(&other).unwrap());
    assert_eq!(s.get_message("zz", "a").unwrap(), None);
}

#[test]
fn state_names_parse_back_and_final_set() {
    for st in State::ALL {
        assert_eq!(st.as_str().parse::<State>().unwrap(), st);
    }
    let finals: Vec<&str> = State::ALL.iter().filter(|s| s.is_final()).map(|s| s.as_str()).collect();
    assert_eq!(finals, ["read", "answered", "evicted", "acked", "delivered", "rejected", "expired"]);
    assert!("bogus".parse::<State>().is_err());
    for d in [Dir::In, Dir::Out, Dir::Local] {
        assert_eq!(d.as_str().parse::<Dir>().unwrap(), d);
    }
}

#[test]
fn set_state_moves_message_and_sets_status() {
    let s = Store::open_memory().unwrap();
    s.put_message(&msg("a", "x", "y", 5)).unwrap();
    assert!(s.set_state("local", "a", State::Pushed, None).unwrap());
    assert_eq!(s.get_message("local", "a").unwrap().unwrap().state, State::Pushed);
    assert!(s.set_state("local", "a", State::Answered, Some("done")).unwrap());
    let m = s.get_message("local", "a").unwrap().unwrap();
    assert_eq!((m.state, m.status.as_deref()), (State::Answered, Some("done")));
    assert!(m.state_ts > 5);
    assert!(!s.set_state("local", "missing", State::Read, None).unwrap());
}

#[test]
fn pending_lists_exclude_final_states() {
    let s = Store::open_memory().unwrap();
    for (i, st) in State::ALL.into_iter().enumerate() {
        let mut m = msg(st.as_str(), "x", "y", 100 - i as i64);
        m.state = st;
        m.dir = if matches!(st, State::Outbox | State::Sent | State::Acked | State::Rejected | State::Expired) { Dir::Out } else { Dir::In };
        s.put_message(&m).unwrap();
    }
    let mut local = msg("loc", "x", "y", 1);
    local.state = State::Queued;
    s.put_message(&local).unwrap();
    assert_eq!(ids(&s.pending_inbound().unwrap()), ["loc", "pushed", "queued"]);
    assert_eq!(ids(&s.pending_outbound().unwrap()), ["sent", "outbox"]);
    s.set_state("local", "sent", State::Acked, None).unwrap();
    assert_eq!(ids(&s.pending_outbound().unwrap()), ["outbox"]);
}

#[test]
fn history_filters_by_agent_peer_and_thread() {
    let s = Store::open_memory().unwrap();
    let mut a = msg("a", "alice", "bob", 1);
    a.thread = Some("t1".into());
    let mut b = msg("b", "bob", "carol", 2);
    b.thread = Some("t1".into());
    b.peer_key = Some("p1".into());
    let c = msg("c", "carol", "dave", 3);
    for m in [&a, &b, &c] {
        s.put_message(m).unwrap();
    }
    let q = |f: fn(&mut HistoryQuery)| {
        let mut q = HistoryQuery::default();
        f(&mut q);
        ids(&s.history(&q).unwrap()).into_iter().map(String::from).collect::<Vec<_>>()
    };
    assert_eq!(q(|_| {}), ["c", "b", "a"]);
    assert_eq!(q(|q| q.agent = Some("bob".into())), ["b", "a"]);
    assert_eq!(q(|q| q.agent = Some("carol".into())), ["c", "b"]);
    assert_eq!(q(|q| q.thread = Some("t1".into())), ["b", "a"]);
    assert_eq!(q(|q| q.peer_key = Some("p1".into())), ["b"]);
    assert_eq!(
        q(|q| {
            q.agent = Some("carol".into());
            q.thread = Some("t1".into());
        }),
        ["b"]
    );
}

#[test]
fn history_text_search_escapes_wildcards() {
    let s = Store::open_memory().unwrap();
    for (id, body) in [("pct", "100% done"), ("plain", "1000 done"), ("under", "a_b"), ("ab", "axb"), ("slash", "c:\\x"), ("case", "HELLO")] {
        let mut m = msg(id, "x", "y", 1);
        m.body = body.into();
        s.put_message(&m).unwrap();
    }
    let find = |t: &str| {
        let q = HistoryQuery { text: Some(t.into()), ..Default::default() };
        ids(&s.history(&q).unwrap()).into_iter().map(String::from).collect::<Vec<_>>()
    };
    assert_eq!(find("0% d"), ["pct"]);
    assert_eq!(find("a_b"), ["under"]);
    assert_eq!(find("\\x"), ["slash"]);
    assert_eq!(find("hello"), ["case"]);
    assert!(find("%").contains(&"pct".to_string()) && find("%").len() == 1);
}

#[test]
fn history_since_before_and_limit() {
    let s = Store::open_memory().unwrap();
    for i in 0..600 {
        s.put_message(&msg(&format!("m{i}"), "x", "y", i)).unwrap();
    }
    let run = |q: HistoryQuery| s.history(&q).unwrap();
    assert_eq!(run(HistoryQuery::default()).len(), 50);
    assert_eq!(run(HistoryQuery::default())[0].id, "m599");
    assert_eq!(run(HistoryQuery { limit: Some(10_000), ..Default::default() }).len(), 500);
    assert_eq!(run(HistoryQuery { limit: Some(0), ..Default::default() }).len(), 1);
    let window = run(HistoryQuery { since: Some(10), before: Some(13), ..Default::default() });
    assert_eq!(ids(&window), ["m12", "m11", "m10"]);
}

#[test]
fn threads_summarize_participants_count_and_last_body() {
    let s = Store::open_memory().unwrap();
    let mut rows = vec![msg("a", "alice", "bob", 1), msg("b", "bob", "alice", 5), msg("c", "carol", "dave", 3), msg("d", "x", "y", 9)];
    rows[0].thread = Some("t1".into());
    rows[1].thread = Some("t1".into());
    rows[1].body = "é".repeat(200);
    rows[2].thread = Some("t2".into());
    for m in &rows {
        s.put_message(m).unwrap();
    }
    let all = s.threads(None, None).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].thread, "t1");
    assert_eq!(all[0].participants, ["alice", "bob"]);
    assert_eq!((all[0].count, all[0].last_ts), (2, 5));
    assert_eq!(all[0].last_body, "é".repeat(120));
    assert_eq!(all[1].thread, "t2");
    let carol = s.threads(Some("carol"), None).unwrap();
    assert_eq!(carol.len(), 1);
    assert_eq!(carol[0].participants, ["carol", "dave"]);
    assert_eq!(s.threads(None, Some(1)).unwrap().len(), 1);
}

#[test]
fn events_are_read_by_cursor_in_order() {
    let s = Store::open_memory().unwrap();
    let ids: Vec<i64> = (0..5).map(|i| s.event("tick", &json!({ "i": i })).unwrap()).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    let first = s.events_after(0, Some(3)).unwrap();
    assert_eq!(first.iter().map(|e| e.data["i"].as_i64().unwrap()).collect::<Vec<_>>(), [0, 1, 2]);
    let rest = s.events_after(first[2].id, None).unwrap();
    assert_eq!(rest.iter().map(|e| e.data["i"].as_i64().unwrap()).collect::<Vec<_>>(), [3, 4]);
    assert_eq!(rest[0].kind, "tick");
    assert!(s.events_after(ids[4], None).unwrap().is_empty());
}

#[test]
fn seen_detects_duplicates_per_peer() {
    let s = Store::open_memory().unwrap();
    assert!(!s.seen_check_insert("p1", "m1", 1).unwrap());
    assert!(s.seen_check_insert("p1", "m1", 2).unwrap());
    assert!(!s.seen_check_insert("p2", "m1", 3).unwrap());
}

#[test]
fn known_agents_upsert_updates_in_place() {
    let s = Store::open_memory().unwrap();
    s.known_upsert("p1", "coder", None, 1).unwrap();
    s.known_upsert("p0", "zed", Some("editor"), 2).unwrap();
    s.known_upsert("p1", "coder", Some("writes code"), 7).unwrap();
    let all = s.known_all().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].peer_key, "p0");
    assert_eq!(all[1], KnownAgent { peer_key: "p1".into(), agent: "coder".into(), about: Some("writes code".into()), last_seen: 7 });
}

#[test]
fn wake_runs_record_start_finish_and_count() {
    let s = Store::open_memory().unwrap();
    let run = |agent: &str| NewWakeRun {
        agent: agent.into(),
        client: "claude".into(),
        trigger_origin: "local".into(),
        trigger_id: "m1".into(),
        thread: Some("t".into()),
        depth: 1,
        log_path: None,
    };
    let a = s.wake_start(&run("alice")).unwrap();
    let b = s.wake_start(&run("alice")).unwrap();
    s.wake_start(&run("bob")).unwrap();
    assert!(s.wake_finish(a, Some(0), "replied").unwrap());
    assert!(!s.wake_finish(999, None, "x").unwrap());
    s.conn().execute("UPDATE wake_runs SET started = started - 3600 WHERE id = ?1", [b]).unwrap();
    let t = now();
    assert_eq!(s.wake_count_since("alice", t - 60).unwrap(), 1);
    assert_eq!(s.wake_count_since("alice", t - 7200).unwrap(), 2);
    assert_eq!(s.wake_count_since("carol", 0).unwrap(), 0);
    let runs = s.wake_runs(None).unwrap();
    assert_eq!(runs.len(), 3);
    assert_eq!(runs.last().unwrap().id, b);
    let done = runs.iter().find(|r| r.id == a).unwrap();
    assert_eq!((done.exit_code, done.outcome.as_deref()), (Some(0), Some("replied")));
    assert!(done.ended.is_some());
    assert_eq!(done.run, run("alice"));
}

#[test]
fn prune_keeps_pending_and_recent_and_removes_old_final() {
    let s = Store::open_memory().unwrap();
    let day = 86_400;
    let now = 100 * day;
    let mut rows = vec![msg("old-final", "x", "y", now - 31 * day), msg("old-pending", "x", "y", now - 31 * day), msg("new-final", "x", "y", now - day)];
    rows[0].state = State::Answered;
    rows[2].state = State::Read;
    let mut out = msg("old-out", "x", "y", now - 40 * day);
    out.dir = Dir::Out;
    out.state = State::Outbox;
    rows.push(out);
    for m in &rows {
        s.put_message(m).unwrap();
    }
    s.event("old", &json!({})).unwrap();
    s.event("new", &json!({})).unwrap();
    s.conn().execute("UPDATE events SET ts = ?1 WHERE kind = 'old'", [now - 31 * day]).unwrap();
    s.conn().execute("UPDATE events SET ts = ?1 WHERE kind = 'new'", [now]).unwrap();
    let w = s
        .wake_start(&NewWakeRun {
            agent: "a".into(),
            client: "c".into(),
            trigger_origin: "local".into(),
            trigger_id: "x".into(),
            thread: None,
            depth: 0,
            log_path: None,
        })
        .unwrap();
    s.conn().execute("UPDATE wake_runs SET started = ?1 WHERE id = ?2", [now - 31 * day, w]).unwrap();
    s.seen_check_insert("p", "old", now - 31 * day).unwrap();
    s.seen_check_insert("p", "new", now).unwrap();

    let stats = s.prune(30, now).unwrap();
    assert_eq!(stats, PruneStats { messages: 1, events: 1, wake_runs: 1, seen: 1 });
    let left = s.history(&HistoryQuery::default()).unwrap();
    let mut left = ids(&left);
    left.sort();
    assert_eq!(left, ["new-final", "old-out", "old-pending"]);
    assert_eq!(s.events_after(0, None).unwrap()[0].kind, "new");
    assert!(s.seen_check_insert("p", "new", now).unwrap());
    assert!(!s.seen_check_insert("p", "old", now).unwrap());
    assert_eq!(s.prune(30, now).unwrap(), PruneStats::default());
}

#[test]
fn prune_counts_from_when_a_message_became_final() {
    let s = Store::open_memory().unwrap();
    let day = 86_400;
    let now = 100 * day;
    let mut read_today = msg("read-today", "x", "y", now - 40 * day);
    read_today.state = State::Read;
    read_today.state_ts = now - day;
    let mut read_long_ago = msg("read-long-ago", "x", "y", now - 40 * day);
    read_long_ago.state = State::Read;
    read_long_ago.state_ts = now - 31 * day;
    s.put_message(&read_today).unwrap();
    s.put_message(&read_long_ago).unwrap();
    assert_eq!(s.prune(30, now).unwrap().messages, 1);
    assert_eq!(ids(&s.history(&HistoryQuery::default()).unwrap()), ["read-today"]);
}

#[test]
fn events_last_returns_the_newest_oldest_first() {
    let s = Store::open_memory().unwrap();
    for k in ["a", "b", "c"] {
        s.event(k, &json!({})).unwrap();
    }
    let kinds: Vec<String> = s.events_last(Some(2)).unwrap().into_iter().map(|e| e.kind).collect();
    assert_eq!(kinds, ["b", "c"]);
}

#[test]
fn concurrent_use_from_four_threads() {
    let dir = TempDir::new("threads");
    let s = Arc::new(Store::open(&dir.0.join("store.db")).unwrap());
    let handles: Vec<_> = (0..4)
        .map(|t| {
            let s = Arc::clone(&s);
            std::thread::spawn(move || {
                for i in 0..50 {
                    let id = format!("t{t}-{i}");
                    assert!(s.put_message(&msg(&id, "x", &format!("agent{t}"), i)).unwrap());
                    s.set_state("local", &id, State::Read, None).unwrap();
                    s.event("put", &json!({ "id": id })).unwrap();
                    s.history(&HistoryQuery { agent: Some(format!("agent{t}")), limit: Some(5), ..Default::default() }).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(s.history(&HistoryQuery { limit: Some(500), ..Default::default() }).unwrap().len(), 200);
    assert_eq!(s.events_after(0, Some(500)).unwrap().len(), 200);
    assert!(s.pending_inbound().unwrap().is_empty());
}

#[test]
fn forgotten_seen_id_is_new_again() {
    let s = Store::open_memory().unwrap();
    assert!(!s.seen_check_insert("p1", "m1", 1).unwrap());
    s.seen_forget("p1", "m1").unwrap();
    assert!(!s.seen_check_insert("p1", "m1", 2).unwrap());
    assert!(s.seen_check_insert("p1", "m1", 3).unwrap());
}

#[test]
fn parties_match_by_direction_and_scope_threads() {
    let s = Store::open_memory().unwrap();
    let on = |m: MsgRow, t: &str| MsgRow { thread: Some(t.into()), ..m };
    // Local x <-> y on t1; local bob talks to remote bob@lab on t1 as well; inbound from ann@lab to x.
    s.put_message(&on(msg("a", "x", "y", 1), "t1")).unwrap();
    s.put_message(&on(msg("b", "y", "x", 2), "t1")).unwrap();
    let out = MsgRow { dir: Dir::Out, peer_name: Some("lab".into()), ..on(msg("c", "x", "bob", 3), "t1") };
    s.put_message(&out).unwrap();
    s.put_message(&MsgRow { origin: "k".into(), dir: Dir::In, peer_name: Some("lab".into()), ..msg("d", "ann@lab", "x", 4) }).unwrap();
    let q = |parties: &[&str]| ids(&s.history(&HistoryQuery { parties: parties.iter().map(|p| p.to_string()).collect(), ..Default::default() }).unwrap()).join(",");
    assert_eq!(q(&["x"]), "d,c,b,a");
    // The outbound message names the remote recipient "bob"; the local agent bob is not part of it.
    assert_eq!(q(&["bob"]), "");
    assert_eq!(q(&["bob@lab"]), "c");
    assert_eq!(q(&["ann@lab"]), "d");
    assert_eq!(q(&["x", "y"]), "b,a");
    assert_eq!(q(&["y", "bob@lab"]), "");
    // y sees thread t1 with its two messages only, not x's message to bob@lab.
    let t = s.party_threads("y", None).unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!((t[0].count, t[0].last_ts, t[0].participants.clone(), t[0].last_body.as_str()), (2, 2, vec!["x".to_string(), "y".into()], "body of b"));
    assert!(s.party_threads("z", None).unwrap().is_empty());
    assert_eq!(s.threads(None, None).unwrap()[0].count, 3);
}

#[test]
fn wake_runs_of_one_agent_and_local_times() {
    let s = Store::open_memory().unwrap();
    for a in ["x", "y", "x"] {
        s.wake_start(&NewWakeRun { agent: a.into(), client: "claude".into(), trigger_origin: "local".into(), trigger_id: "m".into(), thread: None, depth: 0, log_path: None }).unwrap();
    }
    assert_eq!(s.wake_runs_of(Some("x"), None).unwrap().len(), 2);
    assert_eq!(s.wake_runs_of(None, None).unwrap().len(), 3);
    let t = local_times(&[0, 1_800_000_000]).unwrap();
    assert_eq!(t.len(), 2);
    assert!(t.iter().all(|t| t.len() == 16 && t.as_bytes()[10] == b' '), "{t:?}");
}

fn key(b: u8) -> Key {
    Key::from_bytes(&[b; 32]).unwrap()
}

fn encrypted(k: u8) -> StoreOptions {
    StoreOptions { cipher: Some(key(k)), encrypt: true, chain: false }
}

fn chained() -> StoreOptions {
    StoreOptions { chain: true, ..Default::default() }
}

/// Every byte of the database and its -wal file, after a checkpoint.
fn raw_bytes(s: &Store, path: &std::path::Path) -> Vec<u8> {
    s.conn().query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(())).unwrap();
    let mut out = std::fs::read(path).unwrap();
    out.extend(std::fs::read(path.with_extension("db-wal")).unwrap_or_default());
    out
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// A message whose body, file name and redacted text each carry their own marker.
fn marked(id: &str, ts: i64) -> MsgRow {
    let mut m = msg(id, "a", "b", ts);
    m.body = format!("BODYMARK-{id} hello");
    m.file = Some(json!({"name": format!("FILEMARK-{id}.txt"), "bytes": 3}));
    m.redacted = vec![format!("REDACTMARK-{id}")];
    m.thread = Some("t1".into());
    m
}

#[test]
fn protections_are_off_by_default_and_values_stay_plaintext() {
    let dir = TempDir::new("plain-default");
    let path = dir.0.join("courier.db");
    let s = Store::open(&path).unwrap();
    s.put_message(&marked("m1", 10)).unwrap();
    s.event("out", &json!({"file": "EVENTMARK.txt"})).unwrap();
    let raw = raw_bytes(&s, &path);
    for m in ["BODYMARK-m1", "FILEMARK-m1", "REDACTMARK-m1", "EVENTMARK"] {
        assert!(contains(&raw, m), "{m} should be stored as plaintext");
    }
    let (body, hash): (String, Option<Vec<u8>>) = s.conn().query_row("SELECT m.body, e.hash FROM messages m, events e", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(body, "BODYMARK-m1 hello");
    assert_eq!(hash, None);
    assert_eq!(s.verify_chain().unwrap(), ChainReport { start: None, checked: 0, first_bad: None });
}

#[test]
fn encrypted_store_keeps_markers_out_of_the_files_and_reads_them_back() {
    let dir = TempDir::new("encrypted");
    let path = dir.0.join("courier.db");
    let s = Store::open_with(&path, encrypted(1)).unwrap();
    s.put_message(&marked("m1", 10)).unwrap();
    s.put_message(&msg("m2", "a", "c", 20)).unwrap();
    s.event("out", &json!({"file": "EVENTMARK.txt"})).unwrap();
    let raw = raw_bytes(&s, &path);
    for m in ["BODYMARK", "FILEMARK", "REDACTMARK", "EVENTMARK"] {
        assert!(!contains(&raw, m), "{m} found in the raw database");
    }

    let got = s.get_message("local", "m1").unwrap().unwrap();
    assert_eq!(got, marked("m1", 10));
    let all = s.history(&HistoryQuery::default()).unwrap();
    assert_eq!(ids(&all), ["m2", "m1"]);
    let grep = s.history(&HistoryQuery { text: Some("bodymark".into()), ..Default::default() }).unwrap();
    assert_eq!(ids(&grep), ["m1"]);
    let none = s.history(&HistoryQuery { text: Some("absent".into()), ..Default::default() }).unwrap();
    assert!(none.is_empty());
    let limited = s.history(&HistoryQuery { text: Some("body".into()), limit: Some(1), ..Default::default() }).unwrap();
    assert_eq!(ids(&limited), ["m2"]);
    assert_eq!(s.threads(None, None).unwrap()[0].last_body, "BODYMARK-m1 hello");
    assert_eq!(s.party_threads("a", None).unwrap()[0].last_body, "BODYMARK-m1 hello");
    assert_eq!(s.events_last(None).unwrap()[0].data, json!({"file": "EVENTMARK.txt"}));
    drop(s);

    // Reopened with the right key, everything reads back.
    let s = Store::open_with(&path, encrypted(1)).unwrap();
    assert_eq!(s.get_message("local", "m1").unwrap().unwrap().body, "BODYMARK-m1 hello");
}

#[test]
fn wrong_key_is_refused_at_open() {
    let dir = TempDir::new("wrong-key");
    let path = dir.0.join("courier.db");
    Store::open_with(&path, encrypted(1)).unwrap().put_message(&marked("m1", 10)).unwrap();
    let err = Store::open_with(&path, encrypted(2)).err().expect("a wrong key must be refused");
    assert!(err.to_string().contains("does not match"), "{err:#}");
    // Also when only reading with encryption turned off.
    assert!(Store::open_with(&path, StoreOptions { cipher: Some(key(2)), ..Default::default() }).is_err());
}

#[test]
fn values_read_as_encrypted_without_the_key_and_stay_readable_with_it_after_turning_off() {
    let dir = TempDir::new("turn-off");
    let path = dir.0.join("courier.db");
    Store::open_with(&path, encrypted(1)).unwrap().put_message(&marked("m1", 10)).unwrap();

    let s = Store::open(&path).unwrap();
    let m = s.get_message("local", "m1").unwrap().unwrap();
    assert_eq!((m.body.as_str(), m.redacted.clone(), m.file.clone()), (ENCRYPTED, vec![ENCRYPTED.to_string()], Some(json!(ENCRYPTED))));
    drop(s);

    // Encryption off but the key present: old rows read, new rows are plaintext.
    let s = Store::open_with(&path, StoreOptions { cipher: Some(key(1)), ..Default::default() }).unwrap();
    assert_eq!(s.get_message("local", "m1").unwrap().unwrap(), marked("m1", 10));
    s.put_message(&msg("m2", "a", "b", 20)).unwrap();
    let kind: String = s.conn().query_row("SELECT typeof(body) FROM messages WHERE id = 'm2'", [], |r| r.get(0)).unwrap();
    assert_eq!(kind, "text");
    assert_eq!(ids(&s.history(&HistoryQuery { text: Some("BODYMARK".into()), ..Default::default() }).unwrap()), ["m1"]);
}

#[test]
fn swapped_ciphertexts_fail_closed() {
    let dir = TempDir::new("swap");
    let path = dir.0.join("courier.db");
    let s = Store::open_with(&path, encrypted(1)).unwrap();
    s.put_message(&marked("m1", 10)).unwrap();
    s.put_message(&marked("m2", 20)).unwrap();
    s.event("one", &json!({"n": 1})).unwrap();
    s.event("two", &json!({"n": 2})).unwrap();
    {
        let c = s.conn();
        c.execute_batch(
            "CREATE TEMP TABLE m AS SELECT id, body FROM messages;
             UPDATE messages SET body = (SELECT body FROM m WHERE m.id = CASE messages.id WHEN 'm1' THEN 'm2' ELSE 'm1' END);
             UPDATE messages SET file = redacted WHERE id = 'm1';
             CREATE TEMP TABLE e AS SELECT id, data FROM events;
             UPDATE events SET data = (SELECT data FROM e WHERE e.id = 3 - events.id);",
        )
        .unwrap();
    }
    for id in ["m1", "m2"] {
        assert_eq!(s.get_message("local", id).unwrap().unwrap().body, ENCRYPTED, "{id}");
    }
    assert_eq!(s.get_message("local", "m1").unwrap().unwrap().file, Some(json!(ENCRYPTED)));
    assert_eq!(s.get_message("local", "m2").unwrap().unwrap().redacted, ["REDACTMARK-m2"]);
    assert!(s.events_after(0, None).unwrap().iter().all(|e| e.data == json!(ENCRYPTED)));
    assert!(s.history(&HistoryQuery { text: Some("BODYMARK".into()), ..Default::default() }).unwrap().is_empty());
}

#[test]
fn plaintext_rows_are_encrypted_when_encryption_is_turned_on() {
    let dir = TempDir::new("migrate-on");
    let path = dir.0.join("courier.db");
    {
        let s = Store::open(&path).unwrap();
        s.put_message(&marked("m1", 10)).unwrap();
        s.put_message(&msg("m2", "a", "b", 20)).unwrap();
        s.event("out", &json!({"file": "EVENTMARK.txt"})).unwrap();
    }
    let s = Store::open_with(&path, encrypted(1)).unwrap();
    let plain: i64 = s
        .conn()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM messages WHERE typeof(body) != 'blob' OR typeof(redacted) != 'blob' OR (file IS NOT NULL AND typeof(file) != 'blob'))
                  + (SELECT COUNT(*) FROM events WHERE typeof(data) != 'blob')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(plain, 0);
    let raw = raw_bytes(&s, &path);
    for m in ["BODYMARK", "FILEMARK", "REDACTMARK", "EVENTMARK"] {
        assert!(!contains(&raw, m), "{m} left in the raw database after encrypting");
    }
    assert_eq!(s.get_message("local", "m1").unwrap().unwrap(), marked("m1", 10));
    assert_eq!(s.get_message("local", "m2").unwrap().unwrap().body, "body of m2");
    assert_eq!(s.events_last(None).unwrap()[0].data, json!({"file": "EVENTMARK.txt"}));
}

#[test]
fn chain_finds_an_edited_or_deleted_event() {
    let s = Store::init(rusqlite::Connection::open_in_memory().unwrap(), chained()).unwrap();
    for i in 1..=5 {
        s.event("e", &json!({"n": i})).unwrap();
    }
    assert_eq!(s.verify_chain().unwrap(), ChainReport { start: Some(1), checked: 5, first_bad: None });
    s.conn().execute("UPDATE events SET data = '{\"n\":30}' WHERE id = 3", []).unwrap();
    assert_eq!(s.verify_chain().unwrap(), ChainReport { start: Some(1), checked: 2, first_bad: Some(3) });
    s.conn().execute("UPDATE events SET data = '{\"n\":3}' WHERE id = 3", []).unwrap();
    assert_eq!(s.verify_chain().unwrap().first_bad, None);
    s.conn().execute("DELETE FROM events WHERE id = 2", []).unwrap();
    assert_eq!(s.verify_chain().unwrap().first_bad, Some(3));
}

#[test]
fn chain_works_with_encryption_and_events_before_it_are_outside() {
    let dir = TempDir::new("chain-enc");
    let path = dir.0.join("courier.db");
    {
        let s = Store::open(&path).unwrap();
        s.event("before", &json!({})).unwrap();
    }
    let s = Store::open_with(&path, StoreOptions { cipher: Some(key(1)), encrypt: true, chain: true }).unwrap();
    s.event("e", &json!({"file": "x.txt"})).unwrap();
    s.event("e", &json!({"file": "y.txt"})).unwrap();
    assert_eq!(s.verify_chain().unwrap(), ChainReport { start: Some(2), checked: 2, first_bad: None });
    drop(s);
    let err = Store::open(&path).unwrap().verify_chain().err().unwrap();
    assert!(err.to_string().contains("needs the store key"), "{err:#}");
}

#[test]
fn pruning_keeps_the_chain_checkable() {
    let s = Store::init(rusqlite::Connection::open_in_memory().unwrap(), chained()).unwrap();
    for ts in [1_000, 2_000, 3_000, 150_000, 160_000] {
        s.event_at(ts, "e", &json!({"ts": ts})).unwrap();
    }
    // An old timestamp after a recent one (clock moved back) stays, so the rest still links.
    s.event_at(500, "e", &json!({"late": true})).unwrap();
    let stats = s.prune(1, 200_000).unwrap();
    assert_eq!(stats.events, 3);
    assert_eq!(s.verify_chain().unwrap(), ChainReport { start: Some(4), checked: 3, first_bad: None });
    s.event("e", &json!({"after": "prune"})).unwrap();
    assert_eq!(s.verify_chain().unwrap().checked, 4);

    // Everything pruned: the next event links to the anchor.
    s.prune(1, 10_000_000_000).unwrap();
    assert_eq!(s.verify_chain().unwrap(), ChainReport { start: None, checked: 0, first_bad: None });
    s.event("e", &json!({})).unwrap();
    let r = s.verify_chain().unwrap();
    assert_eq!((r.checked, r.first_bad), (1, None));
    s.conn().execute("DELETE FROM meta WHERE key = 'chain_anchor'", []).unwrap();
    assert!(s.verify_chain().unwrap().first_bad.is_some(), "a lost anchor is noticed");
}

#[test]
fn advance_only_moves_forward() {
    let s = Store::open_memory().unwrap();
    let mut m = msg("o1", "alice", "bob", 1);
    (m.origin, m.dir, m.peer_key, m.state) = ("me".into(), Dir::Out, Some("kb".into()), State::Sent);
    s.put_message(&m).unwrap();
    let state = |id: &str, origin: &str| s.get_message(origin, id).unwrap().unwrap().state;
    assert!(s.advance("me", "o1", State::Delivered, Some("kb"), None).unwrap());
    // An ack that arrives after the receipt does not move it back.
    assert!(!s.advance("me", "o1", State::Acked, None, Some("delivered")).unwrap());
    // Only the peer the message went to can report on it.
    assert!(!s.advance("me", "o1", State::Read, Some("kc"), None).unwrap());
    assert_eq!(state("o1", "me"), State::Delivered);
    assert!(s.advance("me", "o1", State::Read, Some("kb"), None).unwrap());
    assert!(!s.advance("me", "o1", State::Delivered, Some("kb"), None).unwrap());
    assert_eq!(state("o1", "me"), State::Read);
    assert!(!s.advance("me", "unknown", State::Read, Some("kb"), None).unwrap());
    // Inbound and local: queued -> pushed -> read, each step once; a peer key never moves them.
    s.put_message(&msg("i1", "x", "y", 1)).unwrap();
    assert!(!s.advance("local", "i1", State::Pushed, Some("kb"), None).unwrap());
    assert!(s.advance("local", "i1", State::Pushed, None, None).unwrap());
    assert!(!s.advance("local", "i1", State::Pushed, None, None).unwrap());
    assert!(s.advance("local", "i1", State::Read, None, None).unwrap());
    assert!(!s.advance("local", "i1", State::Pushed, None, None).unwrap());
    assert_eq!(state("i1", "local"), State::Read);
    // States set only directly never move by advance.
    assert!(!s.advance("local", "i1", State::Answered, None, None).unwrap());
}
