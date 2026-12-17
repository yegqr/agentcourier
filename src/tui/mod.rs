//! `agentcourier tui`: a read-only terminal viewer of machines, agents, threads and live events.
pub mod source;
#[cfg(test)]
mod tests;
mod ui;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{Terminal, backend::Backend};
use source::{Conversation, Fetch, Message, Peers, Source, Thread, WakeRun};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(1);
const LIMIT: usize = 200;
const FEED_KEEP: usize = 500;

/// Set by SIGTERM or SIGHUP so the loop ends and the terminal is restored.
static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pane {
    Machines,
    Threads,
    Messages,
    Feed,
}

const PANES: [Pane; 4] = [Pane::Machines, Pane::Threads, Pane::Messages, Pane::Feed];

/// One row of the machines pane: a machine, or one of its agents.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Row {
    Machine(usize),
    Agent(usize, usize),
}

pub struct App<S> {
    pub src: S,
    pub pane: Pane,
    pub peers: Fetch<Peers>,
    pub threads: Fetch<Vec<Thread>>,
    pub wakes: Fetch<Vec<WakeRun>>,
    pub open: Option<Conversation>,
    pub messages: Fetch<Vec<Message>>,
    pub feed: VecDeque<source::Event>,
    pub feed_note: Option<String>,
    pub cursor: i64,
    pub paused: bool,
    pub filter: String,
    pub filtering: bool,
    pub help: bool,
    pub quit: bool,
    /// Per pane: selected row (machines, threads) or lines scrolled up from the newest (messages, feed).
    pub sel: [usize; 4],
}

impl<S: Source> App<S> {
    pub fn new(src: S) -> Self {
        let mut app = App {
            peers: src.peers(),
            threads: src.threads(LIMIT),
            wakes: src.wake_runs(LIMIT),
            src,
            pane: Pane::Threads,
            open: None,
            messages: Ok(vec![]),
            feed: VecDeque::new(),
            feed_note: None,
            cursor: 0,
            paused: false,
            filter: String::new(),
            filtering: false,
            help: false,
            quit: false,
            sel: [0; 4],
        };
        app.poll_events();
        app
    }

    /// Once a second: fresh peers, new events, and whatever those events touched.
    pub fn tick(&mut self) {
        self.peers = self.src.peers();
        if !self.paused {
            self.poll_events();
        }
    }

    fn poll_events(&mut self) {
        let mut new = vec![];
        // Catch up page by page: the cursor only moves forward, so nothing is read twice.
        loop {
            match self.src.events_after(self.cursor, LIMIT) {
                Ok(evs) => {
                    self.feed_note = None;
                    let full = evs.len() == LIMIT;
                    self.cursor = evs.iter().map(|e| e.id).max().unwrap_or(self.cursor);
                    new.extend(evs);
                    if !full {
                        break;
                    }
                }
                Err(e) => {
                    self.feed_note = Some(e);
                    break;
                }
            }
        }
        if new.is_empty() {
            return;
        }
        let touches = |e: &source::Event| match &self.open {
            Some(Conversation::Thread(id)) => e.thread.as_ref() == Some(id),
            Some(Conversation::With(a)) => mentions(&e.summary, a),
            None => false,
        };
        let reload = new.iter().any(touches);
        if new.iter().any(|e| e.kind.starts_with("wake")) {
            self.wakes = self.src.wake_runs(LIMIT);
        }
        self.feed.extend(new);
        while self.feed.len() > FEED_KEEP {
            self.feed.pop_front();
        }
        self.threads = self.src.threads(LIMIT);
        if reload {
            self.load_open();
        }
    }

    fn load_open(&mut self) {
        if let Some(c) = &self.open {
            self.messages = self.src.history(c, LIMIT);
        }
    }

    pub fn filtered_threads(&self) -> Vec<&Thread> {
        let Ok(all) = &self.threads else { return vec![] };
        let f = self.filter.to_lowercase();
        all.iter()
            .filter(|t| f.is_empty() || [t.id.as_str(), &t.participants.join(" "), &t.preview].iter().any(|s| s.to_lowercase().contains(&f)))
            .collect()
    }

    pub fn rows(&self) -> Vec<Row> {
        let Ok(p) = &self.peers else { return vec![] };
        p.machines.iter().enumerate().flat_map(|(i, m)| std::iter::once(Row::Machine(i)).chain((0..m.agents.len()).map(move |j| Row::Agent(i, j)))).collect()
    }

    fn idx(&self) -> usize {
        PANES.iter().position(|p| *p == self.pane).unwrap_or(0)
    }

    fn move_by(&mut self, d: isize) {
        let i = self.idx();
        let len = match self.pane {
            Pane::Machines => self.rows().len(),
            Pane::Threads => self.filtered_threads().len(),
            // Scrolled panes count from the newest line; drawing clamps the far end.
            Pane::Messages | Pane::Feed => {
                self.sel[i] = self.sel[i].saturating_add_signed(-d);
                return;
            }
        };
        self.sel[i] = self.sel[i].saturating_add_signed(d).min(len.saturating_sub(1));
    }

    fn enter(&mut self) {
        let open = match self.pane {
            Pane::Threads => self.filtered_threads().get(self.sel[1]).map(|t| Conversation::Thread(t.id.clone())),
            Pane::Machines => match (self.rows().get(self.sel[0]), &self.peers) {
                (Some(Row::Agent(i, j)), Ok(p)) => {
                    let m = &p.machines[*i];
                    let a = &m.agents[*j].name;
                    Some(Conversation::With(if m.name == p.node { a.clone() } else { format!("{a}@{}", m.name) }))
                }
                _ => None,
            },
            _ => None,
        };
        if open.is_some() {
            self.open = open;
            self.sel[2] = 0;
            self.pane = Pane::Messages;
            self.load_open();
        }
    }

    pub fn key(&mut self, k: KeyEvent) {
        if k.kind != KeyEventKind::Press {
            return;
        }
        if self.filtering {
            match k.code {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.filtering = false;
                }
                KeyCode::Enter => self.filtering = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) if !c.is_control() => self.filter.push(c),
                _ => {}
            }
            self.sel[1] = 0;
            return;
        }
        let i = self.idx();
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => self.quit = true,
            KeyCode::Esc if self.help => self.help = false,
            KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') => self.help = !self.help,
            KeyCode::Tab => self.pane = PANES[(i + 1) % PANES.len()],
            KeyCode::BackTab => self.pane = PANES[(i + PANES.len() - 1) % PANES.len()],
            KeyCode::Up => self.move_by(-1),
            KeyCode::Down => self.move_by(1),
            KeyCode::PageUp => self.move_by(-10),
            KeyCode::PageDown => self.move_by(10),
            KeyCode::Enter => self.enter(),
            KeyCode::Char('/') => {
                self.filtering = true;
                self.pane = Pane::Threads;
            }
            KeyCode::Char('p') => self.paused = !self.paused,
            _ => {}
        }
    }
}

/// Whether an event summary (`key=value` pairs) names this agent as a whole value, so claude does not match claude-femsim.
fn mentions(summary: &str, agent: &str) -> bool {
    summary.split(' ').any(|kv| kv.split_once('=').is_some_and(|(_, v)| v == agent))
}

/// Draw, wait for a key or the next tick, repeat until quit. `next` waits up to the given time for input.
pub fn run_loop<B: Backend, S: Source>(term: &mut Terminal<B>, app: &mut App<S>, mut next: impl FnMut(Duration) -> std::io::Result<Option<Event>>) -> Result<()>
where
    B::Error: Send + Sync + 'static,
{
    let mut last = Instant::now();
    while !app.quit && !STOP.load(Ordering::Relaxed) {
        term.draw(|f| ui::draw(f, app))?;
        // Short waits so a stop signal is noticed quickly.
        if let Some(Event::Key(k)) = next(TICK.saturating_sub(last.elapsed()).min(Duration::from_millis(250)))? {
            app.key(k);
        }
        if last.elapsed() >= TICK {
            app.tick();
            last = Instant::now();
        }
    }
    Ok(())
}

fn show<S: Source>(src: S) -> Result<()> {
    let mut app = App::new(src);
    // try_init also installs a panic hook that restores the terminal before the message prints.
    let mut term = ratatui::try_init()?;
    // A terminal that reports no size (a bare pty) still gets a readable screen.
    if term.size().is_ok_and(|s| s.width == 0 || s.height == 0) {
        let viewport = ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 100, 30));
        match Terminal::with_options(ratatui::backend::CrosstermBackend::new(std::io::stdout()), ratatui::TerminalOptions { viewport }) {
            Ok(t) => term = t,
            Err(e) => {
                ratatui::restore();
                return Err(e.into());
            }
        }
    }
    let r = run_loop(&mut term, &mut app, |wait| if event::poll(wait)? { event::read().map(Some) } else { Ok(None) });
    ratatui::restore();
    r
}

pub async fn run(demo: bool) -> Result<()> {
    #[cfg(unix)]
    tokio::spawn(async {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut hup)) = (signal(SignalKind::terminate()), signal(SignalKind::hangup())) else { return };
        tokio::select! {
            _ = term.recv() => {}
            _ = hup.recv() => {}
        }
        STOP.store(true, Ordering::Relaxed);
    });
    // The loop blocks on the terminal; the IPC source reaches back into the runtime from that thread.
    if demo {
        tokio::task::spawn_blocking(|| show(source::FixtureSource::demo())).await?
    } else {
        let src = source::IpcSource::connect().await?;
        tokio::task::spawn_blocking(move || show(src)).await?
    }
}
