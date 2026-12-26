//! The full-screen view: the plan on the left, one step on the right.

use crate::page;
use crate::plan::{Here, Item, Plan};
use crate::scan::Guard;
use crate::service::Step;
use crate::session::Session;
use crate::view::{self, Role, bar, cut};
use crate::walk::Progress;
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthStr;

/// From this width on, the list and one step stand side by side.
const WIDE: u16 = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Over {
    Nothing,
    Help,
    Traps,
}

enum Row {
    Heading(Step),
    Item(usize),
}

pub struct App {
    session: Session,
    plan: Option<Plan>,
    looking: Option<Receiver<Result<Plan, String>>>,
    progress: Arc<Progress>,
    since: Instant,
    /// Position in `plan.items`.
    selected: usize,
    /// First row of the list that is shown.
    top: usize,
    scroll: usize,
    /// On a narrow screen: one step instead of the list.
    is_open: bool,
    over: Over,
    over_scroll: usize,
    message: Option<(Role, String)>,
    /// Where the printable page goes.
    folder: PathBuf,
    has_shown_traps: bool,
    quit: bool,
    page_size: usize,
}

pub fn run(session: Session) -> Result<(), String> {
    let folder = std::env::current_dir().map_err(|e| format!("could not find the current folder: {e}"))?;
    let mut app = App::new(session, folder);
    app.look();
    let mut terminal = ratatui::try_init().map_err(|e| format!("the terminal could not be set up: {e}"))?;
    let result = app.turn(&mut terminal);
    ratatui::restore();
    result.map_err(|e| format!("the terminal stopped working: {e}"))
}

impl App {
    pub fn new(session: Session, folder: PathBuf) -> Self {
        Self {
            session,
            plan: None,
            looking: None,
            progress: Arc::default(),
            since: Instant::now(),
            selected: 0,
            top: 0,
            scroll: 0,
            is_open: false,
            over: Over::Nothing,
            over_scroll: 0,
            message: None,
            folder,
            has_shown_traps: false,
            quit: false,
            page_size: 10,
        }
    }

    fn turn(&mut self, terminal: &mut ratatui::DefaultTerminal) -> std::io::Result<()> {
        while !self.quit {
            self.receive();
            terminal.draw(|frame| self.draw(frame))?;
            let wait = if self.looking.is_some() { 80 } else { 1000 };
            if event::poll(Duration::from_millis(wait))?
                && let Event::Key(key) = event::read()?
                && key.kind != KeyEventKind::Release
            {
                self.key(key);
            }
        }
        Ok(())
    }

    /// Looks in the background, so that the screen stays alive.
    fn look(&mut self) {
        if self.looking.is_some() {
            return;
        }
        let (send, receive) = channel();
        self.progress = Arc::default();
        self.since = Instant::now();
        let (session, progress) = (self.session.clone(), self.progress.clone());
        std::thread::spawn(move || {
            let _ = send.send(session.plan(&progress));
        });
        self.looking = Some(receive);
    }

    fn receive(&mut self) {
        let Some(receive) = &self.looking else { return };
        let result = match receive.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("the search stopped unexpectedly".into()),
        };
        self.looking = None;
        match result {
            Ok(plan) => self.show(plan),
            Err(e) => self.message = Some((Role::Bad, e)),
        }
    }

    pub fn show(&mut self, plan: Plan) {
        let before = self.plan.as_ref().and_then(|p| p.items.get(self.selected)).map(|i| i.n);
        let is_first = self.plan.is_none();
        // The same step stays selected, wherever it went.
        self.selected = before.and_then(|n| plan.items.iter().position(|i| i.n == n)).unwrap_or(0);
        if !plan.traps.found.is_empty() && !self.has_shown_traps {
            (self.over, self.over_scroll, self.has_shown_traps) = (Over::Traps, 0, true);
        }
        if !is_first {
            self.message = Some((Role::Good, "Looked again.".into()));
        }
        self.plan = Some(plan);
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return;
        }
        self.message = None;
        if self.over != Over::Nothing {
            match key.code {
                KeyCode::Down | KeyCode::Char('j') => self.over_scroll += 1,
                KeyCode::Up | KeyCode::Char('k') => self.over_scroll = self.over_scroll.saturating_sub(1),
                KeyCode::PageDown => self.over_scroll += 10,
                KeyCode::PageUp => self.over_scroll = self.over_scroll.saturating_sub(10),
                _ => self.over = Over::Nothing,
            }
            return;
        }
        let last = self.plan.as_ref().map_or(0, |p| p.items.len().saturating_sub(1));
        let page = self.page_size;
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc | KeyCode::Left | KeyCode::Backspace | KeyCode::Char('h') if self.is_open => self.is_open = false,
            KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') | KeyCode::F(1) => (self.over, self.over_scroll) = (Over::Help, 0),
            KeyCode::Char('t') if self.plan.is_some() => (self.over, self.over_scroll) = (Over::Traps, 0),
            KeyCode::Char('r') => self.look(),
            KeyCode::Down | KeyCode::Char('j') => self.select((self.selected + 1).min(last)),
            KeyCode::Up | KeyCode::Char('k') => self.select(self.selected.saturating_sub(1)),
            KeyCode::PageDown => self.select((self.selected + page).min(last)),
            KeyCode::PageUp => self.select(self.selected.saturating_sub(page)),
            KeyCode::Home | KeyCode::Char('g') => self.select(0),
            KeyCode::End | KeyCode::Char('G') => self.select(last),
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => self.is_open = true,
            KeyCode::Tab => self.next_open(),
            KeyCode::Char(']') | KeyCode::Char('J') => self.scroll += 3,
            KeyCode::Char('[') | KeyCode::Char('K') => self.scroll = self.scroll.saturating_sub(3),
            KeyCode::Char(' ') | KeyCode::Char('x') => self.tick(),
            KeyCode::Char('e') => self.save_page(),
            _ => {}
        }
    }

    fn select(&mut self, to: usize) {
        if to != self.selected {
            (self.selected, self.scroll) = (to, 0);
        }
    }

    /// The next step that is not done, from here on and then from the top.
    fn next_open(&mut self) {
        let Some(plan) = &self.plan else { return };
        let n = plan.items.len();
        match (1..=n).map(|i| (self.selected + i) % n).find(|i| !plan.items[*i].is_done) {
            Some(at) => self.select(at),
            None => self.message = Some((Role::Good, "Every step is done.".into())),
        }
    }

    fn tick(&mut self) {
        // The search in the background may be about to change the plan.
        if self.looking.is_some() {
            self.message = Some((Role::Warn, "Still looking. One moment.".into()));
            return;
        }
        let (Some(plan), session) = (&mut self.plan, &self.session) else { return };
        let now = crate::machine::now();
        let is_first = plan.started.is_none();
        if is_first && let Err(e) = session.start(plan, now) {
            self.message = Some((Role::Bad, e));
            return;
        }
        let Some(item) = plan.items.get_mut(self.selected) else { return };
        let is_done = !item.is_done;
        match session.mark(&[item.n], is_done, now) {
            Ok(_) => {
                item.is_done = is_done;
                if is_first {
                    self.message =
                        Some((Role::Good, format!("Progress is now kept in {}. No key is in that file.", session.path.display())));
                } else if plan.is_finished() {
                    self.message = Some((Role::Good, "Every step is done.".into()));
                }
            }
            Err(e) => self.message = Some((Role::Bad, e)),
        }
    }

    fn save_page(&mut self) {
        let Some(plan) = &self.plan else { return };
        self.message = Some(match save_page(&self.folder, plan) {
            Ok(path) => (Role::Good, format!("Saved {}. Print it, or take it to a clean computer.", path.display())),
            Err(e) => (Role::Bad, format!("The page could not be saved: {e}")),
        });
    }

    // ---- Drawing

    pub fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        if area.width < 30 || area.height < 8 {
            frame.render_widget(Paragraph::new("Make this window larger."), area);
            return;
        }
        let [head, body, foot] = Layout::vertical([Constraint::Length(3), Constraint::Min(1), Constraint::Length(1)]).areas(area);
        self.draw_head(frame, head);
        if self.plan.is_none() {
            self.draw_wait(frame, body);
        } else if area.width >= WIDE {
            let [left, right] = Layout::horizontal([Constraint::Percentage(46), Constraint::Min(1)]).areas(body);
            self.draw_list(frame, left);
            self.draw_detail(frame, right);
        } else if self.is_open {
            self.draw_detail(frame, body);
        } else {
            self.draw_list(frame, body);
        }
        self.draw_foot(frame, foot);
        self.draw_over(frame, area);
    }

    fn draw_head(&self, frame: &mut Frame, area: Rect) {
        let area = area.inner(Margin { horizontal: 1, vertical: 0 });
        let mut lines = vec![Line::from(vec![
            Span::styled("burnlist", paint(Role::Strong)),
            Span::styled("  keys to cancel, in a safe order", paint(Role::Quiet)),
        ])];
        if let Some(plan) = &self.plan {
            if plan.started.is_some() {
                let (all, left) = (plan.items.len(), plan.left());
                let width = (area.width as usize / 3).clamp(10, 40);
                let role = if left == 0 { Role::Good } else { Role::Accent };
                lines.push(Line::from(vec![
                    Span::styled(bar(all - left, all, width), paint(role)),
                    Span::raw(format!(" {} of {all} done", all - left)),
                ]));
            } else {
                let mut spans = Vec::new();
                for (role, text) in view::headline(plan) {
                    spans.push(Span::styled(text, paint(role)));
                    spans.push(Span::raw(" "));
                }
                lines.push(Line::from(spans));
            }
        }
        frame.render_widget(Paragraph::new(lines), area);
    }

    fn draw_wait(&self, frame: &mut Frame, area: Rect) {
        let area = area.inner(Margin { horizontal: 1, vertical: 1 });
        let mut lines = Vec::new();
        if self.looking.is_some() {
            let seconds = self.since.elapsed().as_secs();
            lines.push(Line::from(format!("{}, {seconds} s", self.progress.text())));
            lines.push(Line::default());
            lines.push(Line::styled("Everything stays on this computer: burnlist has no code to send anything.", paint(Role::Quiet)));
        } else if let Some((role, text)) = &self.message {
            lines.push(Line::styled(text.clone(), paint(*role)));
            lines.push(Line::raw("Press q to leave."));
        }
        frame.render_widget(Paragraph::new(lines).wrap(ratatui::widgets::Wrap { trim: false }), area);
    }

    fn draw_list(&mut self, frame: &mut Frame, area: Rect) {
        let Some(plan) = &self.plan else { return };
        let block = framed("Plan", true);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let mut rows = Vec::new();
        let mut last = None;
        for (i, item) in plan.items.iter().enumerate() {
            let step = item.about().step;
            if last != Some(step) {
                rows.push(Row::Heading(step));
                last = Some(step);
            }
            rows.push(Row::Item(i));
        }
        let height = inner.height as usize;
        self.page_size = height.saturating_sub(2).max(1);
        let at = rows.iter().position(|r| matches!(r, Row::Item(i) if *i == self.selected)).unwrap_or(0);
        // The heading above the first step stays in sight with it.
        let from = if at > 0 && matches!(rows[at - 1], Row::Heading(_)) { at - 1 } else { at };
        if from < self.top {
            self.top = from;
        }
        if at >= self.top + height {
            self.top = at + 1 - height;
        }
        self.top = self.top.min(rows.len().saturating_sub(height));
        let width = inner.width as usize;
        let lines: Vec<Line> = rows
            .iter()
            .skip(self.top)
            .take(height)
            .map(|row| match row {
                Row::Heading(step) => Line::styled(cut(step.title(), width), paint(Role::Strong)),
                Row::Item(i) => item_line(&plan.items[*i], *i == self.selected, plan.started.is_some(), width),
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_detail(&mut self, frame: &mut Frame, area: Rect) {
        let Some(item) = self.plan.as_ref().and_then(|p| Some((p.items.get(self.selected)?, p.started.is_some()))) else { return };
        let block = framed(&format!("Step {}", item.0.n), false);
        let inner = block.inner(area).inner(Margin { horizontal: 1, vertical: 0 });
        frame.render_widget(block, area);
        let lines = view::detail(item.0, item.1, inner.width as usize);
        draw_scrolled(frame, inner, &lines, &mut self.scroll);
    }

    fn draw_foot(&self, frame: &mut Frame, area: Rect) {
        let area = area.inner(Margin { horizontal: 1, vertical: 0 });
        let width = area.width as usize;
        let line = if let (Some((role, text)), true) = (&self.message, self.plan.is_some()) {
            Line::styled(cut(text, width), paint(*role))
        } else if self.looking.is_some() && self.plan.is_some() {
            Line::styled("Looking again...", paint(Role::Accent))
        } else {
            let mut spans = Vec::new();
            let mut used = 0;
            for (key, what) in [
                ("space", "cancelled"),
                ("tab", "next open"),
                ("e", "save page"),
                ("t", "traps"),
                ("r", "look again"),
                ("?", "help"),
                ("q", "quit"),
            ] {
                let size = key.len() + what.len() + 3;
                if used + size > width {
                    break;
                }
                used += size;
                spans.push(Span::styled(key, paint(Role::Accent)));
                spans.push(Span::styled(format!(" {what}  "), paint(Role::Quiet)));
            }
            Line::from(spans)
        };
        frame.render_widget(Paragraph::new(line), area);
    }

    fn draw_over(&mut self, frame: &mut Frame, area: Rect) {
        let (title, lines) = match (self.over, &self.plan) {
            (Over::Nothing, _) => return,
            (Over::Traps, Some(plan)) => ("Traps", view::traps(&plan.traps, area.width.saturating_sub(12).min(92) as usize)),
            _ => ("Help", help(area.width.saturating_sub(12).min(72) as usize)),
        };
        let wide = lines.iter().map(|l| l.iter().map(|(_, t)| t.width()).sum::<usize>()).max().unwrap_or(0) as u16;
        let width = (wide + 6).min(area.width.saturating_sub(4)).max(24);
        let height = (lines.len() as u16 + 2).min(area.height.saturating_sub(2)).max(3);
        let box_area = Rect { x: (area.width - width) / 2, y: (area.height - height) / 2, width, height };
        let block = framed(title, true);
        let inner = block.inner(box_area).inner(Margin { horizontal: 2, vertical: 0 });
        frame.render_widget(Clear, box_area);
        frame.render_widget(block, box_area);
        draw_scrolled(frame, inner, &lines, &mut self.over_scroll);
    }
}

/// Shows the part from `scroll` on, and keeps it inside the text.
fn draw_scrolled(frame: &mut Frame, area: Rect, lines: &[view::Line], scroll: &mut usize) {
    let height = area.height as usize;
    *scroll = (*scroll).min(lines.len().saturating_sub(height));
    let shown: Vec<Line> = lines
        .iter()
        .skip(*scroll)
        .take(height)
        .map(|l| Line::from(l.iter().map(|(role, text)| Span::styled(text.clone(), paint(*role))).collect::<Vec<_>>()))
        .collect();
    frame.render_widget(Paragraph::new(shown), area);
    if *scroll + height < lines.len() {
        let more = if view::is_rich() { " more ↓ " } else { " more " };
        let place = Rect { x: area.right().saturating_sub(more.width() as u16), y: area.bottom(), width: more.width() as u16, height: 1 };
        if place.bottom() <= frame.area().bottom() {
            frame.render_widget(Paragraph::new(more).style(paint(Role::Accent)), place);
        }
    }
}

fn item_line(item: &Item, is_selected: bool, is_kept: bool, width: usize) -> Line<'static> {
    let sign = match (item.is_done, view::is_rich()) {
        (true, true) => "✓",
        (true, false) => "x",
        (false, true) => "○",
        (false, false) => "-",
    };
    let (note, role) = match (&item.here, item.guard) {
        _ if !item.is_key() || item.is_done => ("", Role::Quiet),
        _ if item.is_new => ("new", Role::Warn),
        (Here::Gone, _) if is_kept => ("gone here", Role::Warn),
        (Here::Unknown(_), _) => ("not checked", Role::Warn),
        (_, Guard::Plain) => ("plain", Role::Bad),
        (_, Guard::Keychain) => ("keychain", Role::Warn),
        (_, Guard::Passphrase) => ("passphrase", Role::Good),
    };
    let start = format!(" {sign} {:>3} ", item.n);
    let room = width.saturating_sub(start.width() + note.width() + 2);
    let title = cut(&item.title(), room);
    let gap = " ".repeat(width.saturating_sub(start.width() + title.width() + note.width() + 1));
    let text = if item.is_done && !is_selected { paint(Role::Quiet) } else { Style::new() };
    let line = Line::from(vec![
        Span::styled(start, paint(if item.is_done { Role::Good } else { Role::Quiet })),
        Span::styled(title, text),
        Span::raw(gap),
        Span::styled(note, paint(role)),
        Span::raw(" "),
    ]);
    if is_selected { line.style(Style::new().add_modifier(Modifier::REVERSED)) } else { line }
}

fn framed(title: &str, is_strong: bool) -> Block<'static> {
    let ascii = border::Set {
        top_left: "+",
        top_right: "+",
        bottom_left: "+",
        bottom_right: "+",
        vertical_left: "|",
        vertical_right: "|",
        horizontal_top: "-",
        horizontal_bottom: "-",
    };
    Block::bordered()
        .border_set(if view::is_rich() { border::ROUNDED } else { ascii })
        .border_style(paint(Role::Quiet))
        .title(Span::styled(format!(" {title} "), paint(if is_strong { Role::Strong } else { Role::Plain })))
}

fn paint(role: Role) -> Style {
    // The same colours as the plain output, which leave them out when asked to.
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return match role {
            Role::Strong | Role::Bad => Style::new().add_modifier(Modifier::BOLD),
            Role::Quiet => Style::new().add_modifier(Modifier::DIM),
            _ => Style::new(),
        };
    }
    match role {
        Role::Plain => Style::new(),
        Role::Strong => Style::new().add_modifier(Modifier::BOLD),
        Role::Quiet => Style::new().add_modifier(Modifier::DIM),
        Role::Good => Style::new().fg(Color::LightGreen),
        Role::Warn => Style::new().fg(Color::LightYellow),
        Role::Bad => Style::new().fg(Color::LightRed),
        Role::Accent => Style::new().fg(Color::LightCyan),
        Role::Link => Style::new().fg(Color::LightBlue),
    }
}

fn help(width: usize) -> Vec<view::Line> {
    let mut out = view::Writer::new(width);
    for (key, what) in [
        ("up, down", "go through the steps"),
        ("tab", "the next step that is not done"),
        ("enter", "one step in full, on a narrow screen"),
        ("[ and ]", "scroll the step on the right"),
        ("space", "you cancelled this key at its service (or take that back)"),
        ("e", "save the plan as a web page, to print or to open on another computer"),
        ("t", "traps that delete your files when a key is cancelled"),
        ("r", "look again"),
        ("q", "quit"),
    ] {
        out.wrap(12, key, &[(Role::Plain, what)]);
    }
    out.blank();
    for (word, what) in [
        ("plain", "any program running as you can read it"),
        ("keychain", "not in a file, but the system hands it to programs running as you"),
        ("passphrase", "a thief also needs the passphrase"),
        ("gone here", "no longer on this computer. A stolen copy works until you cancel it"),
    ] {
        out.wrap(12, word, &[(Role::Quiet, what)]);
    }
    out.lines
}

/// Saves the page under a name that is still free.
pub fn save_page(folder: &Path, plan: &Plan) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind, Write};
    let html = page::html(plan, crate::machine::now());
    for n in 1..1000 {
        let path = folder.join(if n == 1 { "burnlist-plan.html".to_string() } else { format!("burnlist-plan-{n}.html") });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(html.as_bytes())?;
                return Ok(path);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(Error::other("there are too many saved pages in this folder"))
}
