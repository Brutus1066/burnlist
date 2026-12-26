//! How it looks in a terminal: lines of words with a role, for the plain output and the
//! full-screen view alike.

use crate::machine::clean;
use crate::plan::{Here, Item, Plan, parts};
use crate::scan::{Guard, Place};
use crate::service::Service;
use crate::traps::{self, Danger, Trap, Traps};
use anstyle::{AnsiColor, Style};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Plain,
    Strong,
    Quiet,
    Good,
    Warn,
    Bad,
    Accent,
    Link,
}

pub type Line = Vec<(Role, String)>;

static IS_RICH: AtomicBool = AtomicBool::new(false);

/// Ticks and lines, for terminals that surely have them. Otherwise ASCII.
pub fn use_rich_signs(is_rich: bool) {
    IS_RICH.store(is_rich, Ordering::Relaxed);
}

pub fn is_rich() -> bool {
    IS_RICH.load(Ordering::Relaxed)
}

fn either(rich: &'static str, plain: &'static str) -> &'static str {
    if is_rich() { rich } else { plain }
}

pub fn dot() -> &'static str {
    either(" · ", " - ")
}

pub fn style(role: Role) -> Style {
    let color = |c: AnsiColor| Style::new().fg_color(Some(c.into()));
    match role {
        Role::Plain => Style::new(),
        Role::Strong => Style::new().bold(),
        // Bright black is invisible in some themes.
        Role::Quiet => Style::new().dimmed(),
        Role::Good => color(AnsiColor::BrightGreen),
        Role::Warn => color(AnsiColor::BrightYellow),
        Role::Bad => color(AnsiColor::BrightRed),
        Role::Accent => color(AnsiColor::BrightCyan),
        Role::Link => color(AnsiColor::BrightBlue),
    }
}

pub fn paint(lines: &[Line]) -> String {
    let mut out = String::new();
    for line in lines {
        for (role, text) in line {
            let style = style(*role);
            let _ = write!(out, "{style}{text}{style:#}");
        }
        out.push('\n');
    }
    out
}

pub struct Writer {
    pub lines: Vec<Line>,
    width: usize,
}

impl Writer {
    pub fn new(width: usize) -> Self {
        Self { lines: Vec::new(), width: width.clamp(24, 110) }
    }

    pub fn blank(&mut self) {
        if self.lines.last().is_some_and(|line| !line.is_empty()) {
            self.lines.push(Vec::new());
        }
    }

    /// Words, broken at the width. Further lines start at `indent`.
    pub fn wrap(&mut self, indent: usize, start: &str, parts: &[(Role, &str)]) {
        let mut line: Line = vec![(Role::Plain, format!("{start:indent$}"))];
        let mut used = line[0].1.width();
        let mut is_start = true;
        for (role, text) in parts {
            for word in clean(text).split(' ').filter(|w| !w.is_empty()) {
                let mut word = word;
                loop {
                    let gap = usize::from(!is_start);
                    if used + gap + word.width() <= self.width {
                        if gap == 1 {
                            line.push((*role, " ".into()));
                        }
                        used += gap + word.width();
                        line.push((*role, word.into()));
                        is_start = false;
                        break;
                    }
                    if !is_start {
                        self.lines.push(std::mem::replace(&mut line, vec![(Role::Plain, " ".repeat(indent))]));
                        (used, is_start) = (indent, true);
                        continue;
                    }
                    // Longer than a whole line, such as a path.
                    let at = split_at(word, self.width.saturating_sub(used).max(8));
                    line.push((*role, word[..at].into()));
                    self.lines.push(std::mem::replace(&mut line, vec![(Role::Plain, " ".repeat(indent))]));
                    used = indent;
                    word = &word[at..];
                    if word.is_empty() {
                        break;
                    }
                }
            }
        }
        if line.len() > 1 || is_start && parts.is_empty() {
            self.lines.push(line);
        }
    }

    pub fn heading(&mut self, text: &str) {
        self.blank();
        let rule = either("─", "-").repeat(self.width.saturating_sub(text.width() + 1).min(40));
        self.lines.push(vec![(Role::Strong, format!("{text} ")), (Role::Quiet, rule)]);
    }

    /// An address, whole, so that a terminal can open it.
    fn link(&mut self, indent: usize, before: &str, url: &str) {
        self.lines.push(vec![(Role::Quiet, format!("{:indent$}{before}", "")), (Role::Link, url.into())]);
    }
}

/// Where to cut so that the first part is at most this wide.
fn split_at(text: &str, width: usize) -> usize {
    let mut used = 0;
    for (i, c) in text.char_indices() {
        used += c.width().unwrap_or(0);
        if used > width && i > 0 {
            return i;
        }
    }
    text.len()
}

/// Cuts at a display width.
pub fn cut(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.into();
    }
    let end = either("…", "..");
    let at = split_at(text, width.saturating_sub(end.width()));
    let mut kept = text[..at].to_string();
    // One wide character can be wider than the space.
    while !kept.is_empty() && kept.width() + end.width() > width {
        kept.pop();
    }
    kept + end
}

pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn day(seconds: i64) -> String {
    jiff::Timestamp::from_second(seconds).map_or_else(|_| "?".into(), |t| t.strftime("%Y-%m-%d").to_string())
}

pub fn place(p: &Place) -> String {
    p.line.map_or_else(|| p.path.clone(), |line| format!("{}:{line}", p.path))
}

fn guard_role(guard: Guard) -> Role {
    match guard {
        Guard::Plain => Role::Bad,
        Guard::Keychain => Role::Warn,
        Guard::Passphrase => Role::Good,
    }
}

/// The one sentence at the top.
pub fn headline(plan: &Plan) -> Vec<(Role, String)> {
    let keys = plan.key_items().filter(|i| i.here == Here::Present).count();
    if keys == 0 {
        return vec![(Role::Good, "No keys found in the places that burnlist knows.".into())];
    }
    let mut services: Vec<&str> = plan.key_items().filter(|i| i.here == Here::Present).map(|i| i.service.as_str()).collect();
    services.dedup();
    services.sort_unstable();
    services.dedup();
    vec![
        (Role::Plain, "A bad program running as you could take".into()),
        (Role::Bad, count(keys, "key", "keys")),
        (Role::Plain, format!("to {}.", count(services.len(), "kind of service", "kinds of service"))),
    ]
}

fn guards_line(out: &mut Writer, plan: &Plan) {
    let mut parts: Vec<(Role, String)> = Vec::new();
    for guard in [Guard::Plain, Guard::Keychain, Guard::Passphrase] {
        let n = plan.key_items().filter(|i| i.here == Here::Present && i.guard == guard).count();
        if n > 0 {
            if !parts.is_empty() {
                parts.push((Role::Quiet, dot().trim().into()));
            }
            parts.push((guard_role(guard), format!("{n} {}", guard.text())));
        }
    }
    if !parts.is_empty() {
        out.wrap(0, "", &borrow(&parts));
    }
}

fn borrow(parts: &[(Role, String)]) -> Vec<(Role, &str)> {
    parts.iter().map(|(r, t)| (*r, t.as_str())).collect()
}

/// `burnlist scan`: what a thief could read now.
pub fn inventory(plan: &Plan, width: usize) -> Vec<Line> {
    let mut out = Writer::new(width);
    traps_short(&mut out, &plan.traps);
    out.wrap(0, "", &borrow(&headline(plan)));
    guards_line(&mut out, plan);
    for (step, groups) in parts(plan) {
        let groups: Vec<_> = groups.iter().filter(|g| g.items[0].is_key()).collect();
        if groups.is_empty() {
            continue;
        }
        out.heading(step.title());
        for g in groups {
            out.wrap(2, "", &[(Role::Accent, &format!("{}:", g.service.name)), (Role::Quiet, g.service.opens)]);
            for item in &g.items {
                key_line(&mut out, 4, "", item);
            }
        }
    }
    footnotes(&mut out, plan);
    out.lines
}

fn key_line(out: &mut Writer, indent: usize, start: &str, item: &Item) {
    let mut parts = vec![
        (Role::Plain, item.label.clone()),
        (Role::Quiet, dot().trim().into()),
        (guard_role(item.guard), item.guard.text().to_string()),
    ];
    if item.places.len() > 1 {
        parts.push((Role::Warn, format!("in {} places", item.places.len())));
    }
    if let Some(at) = item.expires {
        parts.push((Role::Quiet, format!("until {}", day(at))));
    }
    out.wrap(indent, start, &borrow(&parts));
    for p in &item.places {
        out.wrap(indent + 2, "", &[(Role::Quiet, &place(p))]);
    }
}

/// What was not looked at or left out: a short list must not look like a clean bill of health.
fn footnotes(out: &mut Writer, plan: &Plan) {
    let l = &plan.learned;
    let mut learned = Vec::new();
    if !l.emails.is_empty() {
        learned.push(count(l.emails.len(), "email address", "email addresses"));
    }
    if !l.servers.is_empty() {
        learned.push(count(l.servers.len(), "server name", "server names"));
    }
    if !learned.is_empty() || !l.browsers.is_empty() {
        out.heading("Also there for a thief");
        if !learned.is_empty() {
            out.wrap(
                2,
                "",
                &[(
                    Role::Plain,
                    &format!(
                        "{} from git and SSH settings, which tell whose computer this is and where to go next.",
                        learned.join(" and ")
                    ),
                )],
            );
        }
        if !l.browsers.is_empty() {
            out.wrap(
                2,
                "",
                &[(Role::Plain, &format!("Cookies and saved passwords of {}. burnlist does not open them.", l.browsers.join(", ")))],
            );
        }
    }
    let left = &plan.left_out;
    let mut parts = Vec::new();
    for (n, one, many) in [
        (left.placeholders, "placeholder such as \"changeme\"", "placeholders such as \"changeme\""),
        (left.local, "password of a server on this computer", "passwords of servers on this computer"),
        (left.expired, "login that has expired", "logins that have expired"),
        (left.hardware, "key kept in a security key", "keys kept in a security key"),
    ] {
        if n > 0 {
            parts.push(count(n, one, many));
        }
    }
    if !parts.is_empty() {
        out.heading("Left out");
        out.wrap(2, "", &[(Role::Quiet, &parts.join(", "))]);
    }
    if !plan.trouble.is_empty() {
        out.heading("Could not be looked at");
        for t in plan.trouble.iter().take(20) {
            out.wrap(4, "  ?", &[(Role::Warn, &t.path), (Role::Quiet, &t.reason)]);
        }
        if plan.trouble.len() > 20 {
            out.wrap(4, "", &[(Role::Quiet, &format!("and {} more, all in --json", plan.trouble.len() - 20))]);
        }
    }
    out.blank();
    let looked = format!("Read {} in {}.", count(plan.files, "file", "files"), count(plan.folders, "folder", "folders"));
    out.wrap(0, "", &[(Role::Quiet, &looked), (Role::Quiet, "A program can keep keys in places burnlist does not know.")]);
}

/// `burnlist plan`: what to do, in order.
pub fn plan(plan: &Plan, width: usize) -> Vec<Line> {
    let mut out = Writer::new(width);
    traps_short(&mut out, &plan.traps);
    if plan.started.is_some() {
        progress(&mut out, plan);
    } else {
        out.wrap(0, "", &borrow(&headline(plan)));
    }
    for (step, groups) in parts(plan) {
        out.heading(step.title());
        out.wrap(0, "", &[(Role::Quiet, step.why())]);
        for g in &groups {
            out.blank();
            let is_done = g.items.iter().all(|i| i.is_done);
            if g.items[0].is_key() {
                out.wrap(2, "", &[(Role::Accent, g.service.name)]);
                for item in &g.items {
                    let start = format!("{} {:>3} ", tick(item.is_done), item.n);
                    let indent = start.width();
                    key_line(&mut out, indent, &start, item);
                    if let Some((role, text)) = state(item, plan.started.is_some()) {
                        out.wrap(indent + 2, "", &[(role, &text)]);
                    }
                }
            } else {
                let item = g.items[0];
                let start = format!("{} {:>3} ", tick(item.is_done), item.n);
                out.wrap(start.width(), &start, &[(Role::Accent, g.service.name)]);
            }
            if !is_done {
                advice(&mut out, 8, g.service, false);
            }
        }
    }
    footnotes(&mut out, plan);
    out.lines
}

fn tick(is_done: bool) -> &'static str {
    match (is_done, is_rich()) {
        (true, true) => " ✓ ",
        (true, false) => "[x]",
        (false, true) => " ○ ",
        (false, false) => "[ ]",
    }
}

/// What the computer says about a key, next to what you said.
pub fn state(item: &Item, is_kept: bool) -> Option<(Role, String)> {
    if !is_kept || !item.is_key() {
        return None;
    }
    let name = item.about().name;
    Some(match (&item.here, item.is_done) {
        (_, false) if item.is_new => {
            (Role::Warn, "New since you started. If the bad program is still running here, it can take this one too.".into())
        }
        (Here::Gone, false) => {
            (Role::Warn, format!("No longer on this computer. Is it cancelled at {name}? Until then, a stolen copy works."))
        }
        (Here::Gone, true) => (Role::Good, "Cancelled, and no longer on this computer.".into()),
        (Here::Present, true) if item.guard == Guard::Plain => {
            (Role::Quiet, "Cancelled. The dead copy is still here and can be deleted.".into())
        }
        (Here::Present, true) => (Role::Good, "Cancelled.".into()),
        (Here::Unknown(reason), _) => (Role::Warn, format!("Could not be checked. {reason}")),
        _ => return None,
    })
}

/// What to do about one service.
fn advice(out: &mut Writer, indent: usize, s: &Service, is_full: bool) {
    let pad = " ".repeat(indent);
    if is_full {
        out.wrap(indent, &pad, &[(Role::Strong, if crate::service::is_manual(s.id) { "Why" } else { "What it opens" })]);
        out.wrap(indent, &pad, &[(Role::Plain, s.opens)]);
        out.blank();
        out.wrap(indent, &pad, &[(Role::Strong, "What to do")]);
    } else {
        out.wrap(indent, &pad, &[(Role::Quiet, s.opens)]);
    }
    let sign = either("→ ", "> ");
    for line in s.cancel {
        out.wrap(indent + 2, &format!("{pad}{sign}"), &[(Role::Plain, line)]);
    }
    if let Some(url) = s.url {
        out.link(indent + 2, "", url);
    }
    if let Some(trap) = s.trap {
        out.wrap(indent + 2, &format!("{pad}! "), &[(Role::Warn, trap)]);
    }
    if let Some(look) = s.look {
        if is_full {
            out.blank();
            out.wrap(indent, &pad, &[(Role::Strong, "Was it used?")]);
        }
        if look.starts_with("https://") {
            out.link(indent + 2, if is_full { "" } else { "Was it used? " }, look);
        } else {
            let lead = if is_full { "" } else { "Was it used?" };
            out.wrap(indent + 2, "", &[(Role::Quiet, lead), (Role::Quiet, look)]);
        }
    }
    if let (true, Some(source)) = (is_full, s.source) {
        out.blank();
        out.wrap(indent, &pad, &[(Role::Strong, "Where this advice is from")]);
        out.link(indent, "", source);
    }
}

/// Everything about one item, for the full-screen view.
pub fn detail(item: &Item, is_kept: bool, width: usize) -> Vec<Line> {
    let mut out = Writer::new(width);
    out.wrap(0, "", &[(Role::Accent, item.about().name)]);
    if item.is_key() {
        out.wrap(0, "", &[(Role::Strong, &item.label)]);
        let mut parts = vec![(guard_role(item.guard), item.guard.text().to_string())];
        if let Some(at) = item.expires {
            parts.push((Role::Quiet, format!("until {}", day(at))));
        }
        out.wrap(0, "", &borrow(&parts));
        if let Some((role, text)) = state(item, is_kept) {
            out.wrap(0, "", &[(role, &text)]);
        }
        out.blank();
        out.wrap(0, "", &[(Role::Strong, if item.here == Here::Gone { "Where it was" } else { "Where it is" })]);
        for p in &item.places {
            out.wrap(2, "", &[(Role::Plain, &place(p))]);
        }
    }
    out.blank();
    advice(&mut out, 0, item.about(), true);
    out.lines
}

pub fn bar(done: usize, all: usize, width: usize) -> String {
    let filled = (done * width).checked_div(all).unwrap_or(width);
    either("█", "#").repeat(filled) + &either("░", ".").repeat(width - filled)
}

fn progress(out: &mut Writer, plan: &Plan) {
    let (all, left) = (plan.items.len(), plan.left());
    let done = all - left;
    let since = plan.started.map(day).unwrap_or_default();
    let role = if left == 0 { Role::Good } else { Role::Accent };
    out.wrap(
        0,
        "",
        &[(role, &bar(done, all, 24)), (Role::Strong, &format!("{done} of {all} done")), (Role::Quiet, &format!("since {since}"))],
    );
    let gone = plan.key_items().filter(|i| i.here == Here::Gone && !i.is_done).count();
    let new = plan.key_items().filter(|i| i.is_new && !i.is_done).count();
    if gone > 0 {
        let text = format!("{} gone from this computer but not marked as cancelled.", count(gone, "key is", "keys are"));
        out.wrap(0, "", &[(Role::Warn, &text)]);
    }
    if new > 0 {
        out.wrap(0, "", &[(Role::Warn, &format!("{} new since you started.", count(new, "key is", "keys are")))]);
    }
}

fn traps_short(out: &mut Writer, traps: &Traps) {
    if traps.found.is_empty() {
        return;
    }
    for t in &traps.found {
        trap(out, t);
    }
    if traps.found.iter().any(|t| t.danger == Danger::Wiper) {
        out.blank();
        out.wrap(
            0,
            "",
            &[(Role::Bad, "Do not cancel any GitHub key until this is gone. Copy the files you cannot lose to a drive first.")],
        );
    }
    out.blank();
}

fn trap(out: &mut Writer, t: &Trap) {
    out.blank();
    let kind = match t.danger {
        Danger::Wiper => "TRAP",
        Danger::Backdoor => "BACK DOOR",
        Danger::Hook => "HOOK",
    };
    let start = format!("{} ", either("✗", "X"));
    out.wrap(2, &start, &[(Role::Bad, kind), (Role::Strong, &t.title)]);
    for p in &t.places {
        out.wrap(6, "    ", &[(Role::Plain, p)]);
    }
    for line in &t.clear {
        out.wrap(6, &format!("    {}", either("→ ", "> ")), &[(Role::Plain, line)]);
    }
}

/// `burnlist traps`
fn trouble(out: &mut Writer, found: &Traps) {
    for t in &found.trouble {
        out.wrap(4, "  ?", &[(Role::Warn, &format!("{}: {}", t.path, t.reason))]);
    }
}

pub fn traps(found: &Traps, width: usize) -> Vec<Line> {
    let mut out = Writer::new(width);
    traps_short(&mut out, found);
    if found.found.is_empty() {
        let good = format!("None of the traps known on {} are here.", traps::LIST_DATE);
        if found.trouble.is_empty() {
            out.wrap(0, "", &[(Role::Good, &good)]);
        } else {
            out.wrap(0, "", &[(Role::Warn, "No trap was found, but not everything could be looked at:")]);
        }
        trouble(&mut out, found);
        out.wrap(0, "", &[(Role::Plain, "A new one can have another name. Before you cancel a GitHub key, take this computer off the network and copy the files you cannot lose to a drive.")]);
    } else {
        trouble(&mut out, found);
    }
    out.lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|l| l.iter().map(|(_, t)| t.as_str()).collect()).collect()
    }

    #[test]
    fn wraps_inside_the_width() {
        for width in 24..60 {
            let mut out = Writer::new(width);
            out.wrap(
                4,
                "  ?",
                &[
                    (Role::Plain, "some words and a /very/long/path/without/any/space/in/it/日本語日本語日本語日本語日本語"),
                    (Role::Bad, "end"),
                ],
            );
            for line in text(&out.lines) {
                assert!(line.width() <= width, "{width}: {line}");
            }
            assert!(text(&out.lines).last().unwrap().ends_with("end"));
        }
    }

    #[test]
    fn cuts_by_width() {
        for width in 2..12 {
            assert!(cut("日本語 and more", width).width() <= width);
        }
        assert_eq!(cut("short", 5), "short");
    }

    #[test]
    fn the_bar_is_always_full_width() {
        for (done, all) in [(0, 0), (0, 7), (3, 7), (7, 7)] {
            assert_eq!(bar(done, all, 20).chars().count(), 20);
        }
    }
}
