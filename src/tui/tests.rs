use super::source::{Conversation, Event, FixtureSource, Message, NOT_YET, Peers, Source, Thread, WakeRun};
use super::*;
use ratatui::backend::TestBackend;

fn app() -> App<FixtureSource> {
    App::new(FixtureSource::demo())
}

fn screen<S: Source>(app: &mut App<S>) -> String {
    let mut t = Terminal::new(TestBackend::new(150, 40)).unwrap();
    t.draw(|f| ui::draw(f, app)).unwrap();
    let buf = t.backend().buffer();
    buf.content().chunks(buf.area.width as usize).map(|row| row.iter().map(|c| c.symbol()).collect::<String>() + "\n").collect()
}

fn press<S: Source>(app: &mut App<S>, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn typed<S: Source>(app: &mut App<S>, s: &str) {
    s.chars().for_each(|c| press(app, KeyCode::Char(c)));
}

fn event(id: i64, kind: &str, summary: &str, thread: Option<&str>) -> Event {
    Event { id, ts: ui::now(), kind: kind.into(), summary: summary.into(), thread: thread.map(String::from) }
}

#[test]
fn renders_all_panes() {
    let s = screen(&mut app());
    for want in [
        "agentcourier",
        "node studio",
        "machines 1/2 connected",
        "unread 2",
        "UTC",
        "Machines and agents",
        "claude-femsim",
        "gemini-notes",
        "codex-sim",
        "lab-box",
        "Threads",
        "Wake runs",
        "Messages",
        "select a thread",
        "Live feed",
        "link_down",
        "peer=lab-box",
    ] {
        assert!(s.contains(want), "missing {want:?} in\n{s}");
    }
}

#[test]
fn enter_opens_the_selected_thread() {
    let mut a = app();
    assert_eq!(a.pane, Pane::Threads);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.open, Some(Conversation::Thread("t-notes".into())));
    assert_eq!(a.pane, Pane::Messages);
    let s = screen(&mut a);
    assert!(s.contains("Thread t-notes"), "{s}");
    assert!(s.contains("summarize section 3"), "{s}");
    assert!(!s.contains("finer grid takes"), "{s}");
}

#[test]
fn enter_on_an_agent_shows_everything_with_it() {
    let mut a = app();
    press(&mut a, KeyCode::BackTab);
    assert_eq!(a.pane, Pane::Machines);
    // Rows: studio, claude-courier, codex-paper, anna-laptop, claude-femsim.
    (0..4).for_each(|_| press(&mut a, KeyCode::Down));
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.open, Some(Conversation::With("claude-femsim@anna-laptop".into())));
    let s = screen(&mut a);
    assert!(s.contains("max error 0.8 percent"), "{s}");
}

#[test]
fn escape_sequences_in_a_body_are_not_drawn() {
    let mut src = FixtureSource::demo();
    let body = "\x1b[31mred alert\x1b[0m \x1b]0;owned\x07title \x1b]8;;http://x\x1b\\link\u{202e} \u{9b}2J";
    src.messages.push(("t-mesh".into(), Message { ts: ui::now(), from: "x".into(), to: "y".into(), state: "read".into(), body: body.into() }));
    let mut a = App::new(src);
    press(&mut a, KeyCode::Enter);
    let s = screen(&mut a);
    assert!(s.contains("red alert title link"), "{s}");
    for bad in ["\x1b", "[31m", "[0m", "owned", "8;;", "\u{202e}", "\u{9b}"] {
        assert!(!s.contains(bad), "{bad:?} reached the screen");
    }
}

#[test]
fn clean_keeps_text_and_drops_controls() {
    assert_eq!(ui::clean("a\tb\nc\rd\x07e\x1b[1;2Hf\x1bcg"), "a b cdefg");
    assert_eq!(ui::clean("plain ünïcode"), "plain ünïcode");
}

#[test]
fn filter_narrows_threads() {
    let mut a = app();
    assert_eq!(a.filtered_threads().len(), 3);
    press(&mut a, KeyCode::Char('/'));
    typed(&mut a, "GEMINI");
    press(&mut a, KeyCode::Enter);
    assert!(!a.filtering);
    let ids: Vec<&str> = a.filtered_threads().iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["t-notes"]);
    let s = screen(&mut a);
    assert!(s.contains("Threads /GEMINI"), "{s}");
    assert!(!s.contains("Done: max error"), "{s}");
    // q while filtering is text, not quit; Esc clears the filter.
    press(&mut a, KeyCode::Char('/'));
    press(&mut a, KeyCode::Char('q'));
    assert!(!a.quit);
    press(&mut a, KeyCode::Esc);
    assert_eq!(a.filtered_threads().len(), 3);
}

#[test]
fn pause_stops_the_feed() {
    let mut a = app();
    let before = a.feed.len();
    press(&mut a, KeyCode::Char('p'));
    a.src.events.push(event(100, "send", "from=late", None));
    a.tick();
    assert_eq!(a.feed.len(), before);
    assert!(screen(&mut a).contains("paused"));
    press(&mut a, KeyCode::Char('p'));
    a.tick();
    assert_eq!(a.feed.len(), before + 1);
    assert_eq!(a.cursor, 100);
    assert!(screen(&mut a).contains("from=late"));
}

#[test]
fn an_event_on_the_open_thread_reloads_it() {
    let mut a = app();
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.open, Some(Conversation::Thread("t-mesh".into())));
    a.src.messages.push(("t-mesh".into(), Message { ts: ui::now(), from: "claude-courier".into(), to: "claude-femsim@anna-laptop".into(), state: "sent".into(), body: "thanks, merging now".into() }));
    a.tick();
    assert!(!screen(&mut a).contains("merging now"), "no event yet, no reload");
    a.src.events.push(event(50, "send", "from=claude-courier", Some("t-mesh")));
    a.tick();
    assert!(screen(&mut a).contains("thanks, merging now"));
}

#[test]
fn quit_key_ends_the_loop() {
    let mut a = app();
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    let mut keys = vec![KeyCode::Tab, KeyCode::Down, KeyCode::Char('?'), KeyCode::Char('q')].into_iter();
    run_loop(&mut term, &mut a, |_| Ok(Some(crossterm::event::Event::Key(KeyEvent::new(keys.next().expect("loop did not stop at q"), KeyModifiers::NONE))))).unwrap();
    assert!(a.quit);
    assert_eq!(a.pane, Pane::Messages);
}

#[test]
fn help_opens_and_esc_closes_it_then_quits() {
    let mut a = app();
    press(&mut a, KeyCode::Char('?'));
    assert!(screen(&mut a).contains("Read-only"));
    press(&mut a, KeyCode::Esc);
    assert!(!a.help && !a.quit);
    press(&mut a, KeyCode::Esc);
    assert!(a.quit);
}

/// A node that only knows `peers`.
struct Old;

impl Source for Old {
    fn peers(&self) -> Fetch<Peers> {
        Ok(Peers { node: "here".into(), ..Default::default() })
    }
    fn threads(&self, _: usize) -> Fetch<Vec<Thread>> {
        Err(NOT_YET.into())
    }
    fn history(&self, _: &Conversation, _: usize) -> Fetch<Vec<Message>> {
        Err(NOT_YET.into())
    }
    fn events_after(&self, _: i64, _: usize) -> Fetch<Vec<Event>> {
        Err(NOT_YET.into())
    }
    fn wake_runs(&self, _: usize) -> Fetch<Vec<WakeRun>> {
        Err(NOT_YET.into())
    }
}

#[test]
fn missing_ops_show_a_quiet_line() {
    let mut a = App::new(Old);
    a.tick();
    let s = screen(&mut a);
    assert!(s.contains("node here"), "{s}");
    assert!(s.matches(NOT_YET).count() >= 3, "{s}");
    assert_eq!(source::quiet(anyhow::anyhow!("unsupported op \"threads\"")), NOT_YET);
    assert_eq!(source::quiet(anyhow::anyhow!("node connection closed")), "node connection closed");
}

#[test]
fn event_summary_is_metadata_only() {
    let s = source::summarize(&serde_json::json!({"from": "a", "to": "b@m", "body": "secret", "n": 2, "file": {"x": 1}}));
    assert_eq!(s, "from=a to=b@m n=2");
}

#[test]
fn events_match_whole_agent_names() {
    assert!(mentions("from=claude to=codex-paper", "claude"));
    assert!(mentions("agent=claude-femsim@anna-laptop", "claude-femsim@anna-laptop"));
    assert!(!mentions("from=claude-femsim to=codex-paper", "claude"));
    assert!(!mentions("from=codex-paper to=claude-femsim@anna-laptop", "claude-femsim"));
}
