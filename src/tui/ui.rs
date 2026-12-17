//! Drawing. Everything that came from a peer is untrusted and passes through `clean` first.
use super::source::{Conversation, Source};
use super::{App, Pane, Row};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph};

const HELP: &[(&str, &str)] = &[
    ("Tab / Shift-Tab", "next / previous pane"),
    ("Up Down PgUp PgDn", "move or scroll"),
    ("Enter", "open the thread, or everything with the agent"),
    ("/", "filter threads by text (Enter keeps, Esc clears)"),
    ("p", "pause or resume the live feed"),
    ("?", "this help"),
    ("q or Esc", "quit"),
];

/// One printable line: no escape sequences, no control or direction-override characters.
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => match it.next() {
                // CSI: parameters up to a final byte.
                Some('[') => {
                    for c in it.by_ref() {
                        if ('\x40'..='\x7e').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC and other string commands: up to BEL or ESC \.
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    while let Some(c) = it.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' {
                            it.next_if_eq(&'\\');
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\t' | '\n' => out.push(' '),
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Word wrap by character count; a word longer than the line is cut.
fn wrap(line: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let (mut out, mut cur, mut n) = (vec![], String::new(), 0);
    for word in line.split(' ') {
        let w = word.chars().count();
        if n > 0 && n + 1 + w > width {
            out.push(std::mem::take(&mut cur));
            n = 0;
        }
        if n > 0 {
            cur.push(' ');
            n += 1;
        }
        for c in word.chars() {
            if n == width {
                out.push(std::mem::take(&mut cur));
                n = 0;
            }
            cur.push(c);
            n += 1;
        }
    }
    out.push(cur);
    out
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Time of day (UTC) for today, the date for older times.
pub fn when(ts: i64) -> String {
    if ts <= 0 {
        return "-".into();
    }
    if ts.div_euclid(86_400) == now().div_euclid(86_400) {
        let s = ts.rem_euclid(86_400);
        format!("{:02}:{:02}", s / 3600, s % 3600 / 60)
    } else {
        let (y, m, d) = civil(ts.div_euclid(86_400));
        format!("{y}-{m:02}-{d:02}")
    }
}

fn pane_block<S>(app: &App<S>, pane: Pane, title: String) -> Block<'static> {
    let style = if app.pane == pane { Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD) } else { Style::new().fg(Color::DarkGray) };
    Block::bordered().border_style(style).title(title)
}

fn dot(online: bool) -> Span<'static> {
    if online { Span::styled("● ", Style::new().fg(Color::Green)) } else { Span::styled("○ ", Style::new().fg(Color::DarkGray)) }
}

fn note(s: &str) -> Paragraph<'static> {
    Paragraph::new(clean(s)).style(Style::new().fg(Color::DarkGray))
}

/// Lines anchored at the bottom: `back` lines scrolled up from the newest, clamped and stored.
fn bottom(lines: Vec<Line<'static>>, height: usize, back: &mut usize) -> Paragraph<'static> {
    let max = lines.len().saturating_sub(height);
    *back = (*back).min(max);
    let top = (max - *back).min(u16::MAX as usize) as u16;
    Paragraph::new(lines).scroll((top, 0))
}

pub fn draw<S: Source>(f: &mut Frame, app: &mut App<S>) {
    let [top, body, feed] = Layout::vertical([Constraint::Length(1), Constraint::Min(6), Constraint::Length(9)]).areas(f.area());
    let [left, mid, right] = Layout::horizontal([Constraint::Percentage(24), Constraint::Percentage(30), Constraint::Percentage(46)]).areas(body);
    let [machines_area, wakes_area] = Layout::vertical([Constraint::Min(4), Constraint::Length(6)]).areas(left);
    top_bar(f, top, app);
    machines(f, machines_area, app);
    wakes(f, wakes_area, app);
    threads(f, mid, app);
    messages(f, right, app);
    events(f, feed, app);
    if app.help {
        help(f);
    }
}

fn top_bar<S>(f: &mut Frame, area: Rect, app: &App<S>) {
    let mut spans = vec![Span::styled(" agentcourier ", Style::new().fg(Color::Black).bg(Color::Magenta).bold())];
    match &app.peers {
        Ok(p) => {
            let others: Vec<_> = p.machines.iter().filter(|m| m.name != p.node).collect();
            let up = others.iter().filter(|m| m.online).count();
            spans.push(Span::raw(format!("  node {}  machines {up}/{} connected  unread {}", clean(&p.node), others.len(), p.unread)));
        }
        Err(e) => spans.push(Span::styled(format!("  {}", clean(e)), Style::new().fg(Color::Red))),
    }
    if app.paused {
        spans.push(Span::styled("  feed paused", Style::new().fg(Color::Yellow)));
    }
    if app.filtering || !app.filter.is_empty() {
        spans.push(Span::styled(format!("  filter /{}", clean(&app.filter)), Style::new().fg(Color::Yellow)));
    }
    spans.push(Span::styled("  ? help", Style::new().fg(Color::DarkGray)));
    f.render_widget(Paragraph::new(Line::from(spans)), area);
    let s = now().rem_euclid(86_400);
    let clock = format!("{:02}:{:02}:{:02} UTC ", s / 3600, s % 3600 / 60, s % 60);
    f.render_widget(Paragraph::new(clock).alignment(Alignment::Right), area);
}

fn machines<S: Source>(f: &mut Frame, area: Rect, app: &App<S>) {
    let block = pane_block(app, Pane::Machines, " Machines and agents ".into());
    let Ok(p) = &app.peers else {
        let e = app.peers.as_ref().err().cloned().unwrap_or_default();
        f.render_widget(note(&e).block(block), area);
        return;
    };
    let items: Vec<ListItem> = app
        .rows()
        .into_iter()
        .map(|r| match r {
            Row::Machine(i) => {
                let m = &p.machines[i];
                let tag = if m.name == p.node { " (this machine)" } else { "" };
                let ms = m.latency_ms.filter(|_| m.online).map_or_else(String::new, |l| format!("  {l:.0} ms"));
                ListItem::new(Line::from(vec![dot(m.online), Span::styled(clean(&m.name), Style::new().bold()), Span::raw(tag), Span::styled(ms, Style::new().fg(Color::DarkGray))]))
            }
            Row::Agent(i, j) => {
                let a = &p.machines[i].agents[j];
                ListItem::new(Line::from(vec![Span::raw("  "), dot(a.online), Span::raw(clean(&a.name))]))
            }
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.sel[0]));
    f.render_stateful_widget(List::new(items).block(block).highlight_style(Style::new().reversed()), area, &mut state);
}

fn wakes<S>(f: &mut Frame, area: Rect, app: &App<S>) {
    let block = Block::bordered().border_style(Style::new().fg(Color::DarkGray)).title(" Wake runs ");
    match &app.wakes {
        Ok(w) if w.is_empty() => f.render_widget(note("none yet").block(block), area),
        Ok(w) => {
            let lines: Vec<Line> = w.iter().map(|r| Line::raw(format!("{} {} {} {}", when(r.started), clean(&r.agent), clean(&r.client), clean(&r.outcome)))).collect();
            f.render_widget(Paragraph::new(lines).block(block), area);
        }
        Err(e) => f.render_widget(note(e).block(block), area),
    }
}

fn threads<S: Source>(f: &mut Frame, area: Rect, app: &App<S>) {
    let title = if app.filter.is_empty() { " Threads ".to_string() } else { format!(" Threads /{} ", clean(&app.filter)) };
    let block = pane_block(app, Pane::Threads, title);
    if let Err(e) = &app.threads {
        f.render_widget(note(e).block(block), area);
        return;
    }
    let width = area.width.saturating_sub(4) as usize;
    let list = app.filtered_threads();
    if list.is_empty() {
        f.render_widget(note(if app.filter.is_empty() { "no threads yet" } else { "no thread matches the filter" }).block(block), area);
        return;
    }
    let items: Vec<ListItem> = list
        .iter()
        .map(|t| {
            let head = Line::from(vec![
                Span::styled(clean(&t.participants.join(", ")), Style::new().bold()),
                Span::styled(format!("  {} msg  {}", t.count, when(t.last_ts)), Style::new().fg(Color::DarkGray)),
            ]);
            let preview: String = clean(&t.preview).chars().take(width).collect();
            ListItem::new(vec![head, Line::styled(format!("  {preview}"), Style::new().fg(Color::Gray))])
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.sel[1]));
    f.render_stateful_widget(List::new(items).block(block).highlight_style(Style::new().reversed()), area, &mut state);
}

fn messages<S: Source>(f: &mut Frame, area: Rect, app: &mut App<S>) {
    let title = match &app.open {
        Some(Conversation::Thread(id)) => format!(" Thread {} ", clean(id)),
        Some(Conversation::With(a)) => format!(" With {} ", clean(a)),
        None => " Messages ".into(),
    };
    let block = pane_block(app, Pane::Messages, title);
    let msgs = match (&app.open, &app.messages) {
        (None, _) => return f.render_widget(note("select a thread and press Enter").block(block), area),
        (_, Err(e)) => return f.render_widget(note(e).block(block), area),
        (_, Ok(m)) => m,
    };
    let width = area.width.saturating_sub(4) as usize;
    let mut lines = vec![];
    for m in msgs {
        lines.push(Line::from(vec![
            Span::styled(when(m.ts), Style::new().fg(Color::DarkGray)),
            Span::styled(format!(" {}", clean(&m.from)), Style::new().fg(Color::Magenta).bold()),
            Span::raw(" -> "),
            Span::styled(clean(&m.to), Style::new().fg(Color::Cyan)),
            Span::styled(format!("  [{}]", clean(&m.state)), Style::new().fg(Color::DarkGray)),
        ]));
        for l in m.body.lines() {
            lines.extend(wrap(&clean(l), width).into_iter().map(|w| Line::raw(format!("  {w}"))));
        }
        lines.push(Line::raw(""));
    }
    let inner = block.inner(area).height as usize;
    let p = bottom(lines, inner, &mut app.sel[2]);
    f.render_widget(p.block(block), area);
}

fn events<S: Source>(f: &mut Frame, area: Rect, app: &mut App<S>) {
    let title = if app.paused { " Live feed (paused, p resumes) ".to_string() } else { " Live feed ".to_string() };
    let block = pane_block(app, Pane::Feed, title);
    let mut lines: Vec<Line> = app
        .feed
        .iter()
        .map(|e| {
            let s = e.ts.rem_euclid(86_400);
            Line::from(vec![
                Span::styled(format!("{:02}:{:02}:{:02} ", s / 3600, s % 3600 / 60, s % 60), Style::new().fg(Color::DarkGray)),
                Span::styled(format!("{:<10}", clean(&e.kind)), Style::new().fg(Color::Yellow)),
                Span::raw(clean(&e.summary)),
            ])
        })
        .collect();
    if let Some(n) = &app.feed_note {
        lines.push(Line::styled(clean(n), Style::new().fg(Color::DarkGray)));
    } else if lines.is_empty() {
        lines.push(Line::styled("no events yet", Style::new().fg(Color::DarkGray)));
    }
    let inner = block.inner(area).height as usize;
    let p = bottom(lines, inner, &mut app.sel[3]);
    f.render_widget(p.block(block), area);
}

fn help(f: &mut Frame) {
    let area = f.area();
    let w = 64.min(area.width);
    let h = (HELP.len() as u16 + 4).min(area.height);
    let r = Rect::new(area.x + (area.width - w) / 2, area.y + (area.height - h) / 2, w, h);
    let mut lines: Vec<Line> = HELP.iter().map(|(k, v)| Line::from(vec![Span::styled(format!(" {k:<18}"), Style::new().bold()), Span::raw(*v)])).collect();
    lines.push(Line::styled(" Read-only: this screen never sends anything.", Style::new().fg(Color::DarkGray)));
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Keys ").border_style(Style::new().fg(Color::Cyan))), r);
}
