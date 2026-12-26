//! The full-screen view, drawn into memory.

mod common;

use burnlist::app::App;
use burnlist::look::Scope;
use burnlist::machine::Os;
use burnlist::plan::Plan;
use burnlist::session::Session;
use burnlist::walk::Progress;
use common::{Home, full};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

fn session(home: &Home) -> Session {
    let scope = Scope { home: Some(home.dir.path().to_path_buf()), ..Scope::default() };
    Session { scope, path: home.path("state/plan.json") }
}

fn plan(home: &Home) -> Plan {
    session(home).plan(&Progress::default()).unwrap()
}

fn open(home: &Home) -> App {
    let mut app = App::new(session(home), home.dir.path().to_path_buf());
    app.show(plan(home));
    app
}

fn press(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn screen(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| app.draw(f)).unwrap();
    let buffer = terminal.backend().buffer();
    let lines: Vec<String> =
        (0..height).map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect::<String>().trim_end().to_string()).collect();
    lines.join("\n")
}

#[test]
fn every_size_and_key_draws_without_a_key_on_it() {
    let home = full(Os::Linux);
    let mut app = open(&home);
    let keys = [
        KeyCode::Down,
        KeyCode::Tab,
        KeyCode::PageDown,
        KeyCode::Enter,
        KeyCode::Char(']'),
        KeyCode::Char(' '),
        KeyCode::Char('?'),
        KeyCode::Down,
        KeyCode::Esc,
        KeyCode::Char('t'),
        KeyCode::Char('x'),
        KeyCode::Esc,
        KeyCode::End,
        KeyCode::Char(']'),
        KeyCode::Char('['),
        KeyCode::Up,
        KeyCode::Home,
        KeyCode::PageUp,
    ];
    for (i, key) in keys.iter().cycle().take(400).enumerate() {
        press(&mut app, *key);
        let (width, height) = ((i * 37 % 200 + 1) as u16, (i * 13 % 60 + 1) as u16);
        let text = screen(&mut app, width, height);
        for secret in home.planted.borrow().iter().filter(|s| s.len() >= 12) {
            assert!(!text.contains(&secret[secret.len() - 10..]), "{width}x{height}: {text}");
        }
    }
}

#[test]
fn the_selected_step_is_always_in_sight() {
    let home = full(Os::Linux);
    let count = plan(&home).items.len();
    let mut app = open(&home);
    for (key, order) in [(KeyCode::Down, 1..=count), (KeyCode::Up, 1..=count)] {
        for i in order {
            let n = if key == KeyCode::Down { i } else { count + 1 - i };
            let text = screen(&mut app, 120, 14);
            assert!(text.contains(&format!("Step {n} ")), "{n}: {text}");
            assert!(text.lines().any(|l| l.contains(&format!(" {n} "))), "{n}: {text}");
            press(&mut app, key);
        }
    }
}

#[test]
fn space_starts_the_plan_and_marks_the_step() {
    let home = Home::new(Os::Linux);
    home.write(".vault-token", &home.key("hvs.", 40));
    let mut app = open(&home);
    assert!(screen(&mut app, 120, 30).contains("could take 1 key to 1 kind of service"));
    for _ in 0..4 {
        press(&mut app, KeyCode::Down);
    }
    press(&mut app, KeyCode::Char(' '));
    let text = screen(&mut app, 160, 30);
    assert!(text.contains("1 of 7 done") && text.contains("No key is in that file"), "{text}");
    let after = plan(&home);
    let done: Vec<_> = after.items.iter().filter(|i| i.is_done).map(|i| i.service.as_str()).collect();
    assert_eq!(done, ["vault"]);
    press(&mut app, KeyCode::Char(' '));
    assert_eq!(plan(&home).left(), 7);
}

#[test]
fn a_trap_is_shown_first() {
    let home = Home::new(Os::Linux);
    home.write(".config/gh-token-monitor/token", "x");
    let mut app = open(&home);
    let text = screen(&mut app, 110, 30);
    assert!(text.contains("TRAP gh-token-monitor") && text.contains("Do not cancel any GitHub key"), "{text}");
    press(&mut app, KeyCode::Enter);
    assert!(!screen(&mut app, 110, 30).contains("TRAP gh-token-monitor"));
}

#[test]
fn e_saves_a_page_and_never_over_another() {
    let home = Home::new(Os::Linux);
    home.write("burnlist-plan.html", "mine");
    let mut app = open(&home);
    press(&mut app, KeyCode::Char('e'));
    assert_eq!(std::fs::read_to_string(home.path("burnlist-plan.html")).unwrap(), "mine");
    assert!(std::fs::read_to_string(home.path("burnlist-plan-2.html")).unwrap().starts_with("<!doctype html>"));
}
