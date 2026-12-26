//! Draws the pictures in docs/ from a made-up home folder. Run by hand:
//! `BURNLIST_PICTURE=folder cargo test --test picture -- --ignored`

mod common;

use burnlist::app::App;
use burnlist::look::Scope;
use burnlist::machine::Os;
use burnlist::session::Session;
use burnlist::walk::Progress;
use burnlist::{page, view};
use common::{Home, NOW, pem, ssh_key};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};
use std::fmt::Write as _;

fn demo() -> Home {
    let h = Home::new(Os::Linux);
    let gh = h.key("ghp_", 36);
    h.write(".git-credentials", &format!("https://sam:{gh}@github.com\n"));
    h.write(
        "work/shop/.env",
        &format!(
            "GITHUB_TOKEN={gh}\nSTRIPE_SECRET_KEY={}\nDATABASE_URL=postgres://app:{}@db.shop.example.net/shop\n",
            h.key("sk_live_", 40),
            h.key("u", 20)
        ),
    );
    h.write("work/bot/.env", &format!("GITHUB_TOKEN={gh}\nTELEGRAM_TOKEN={}\n", h.key("739105826:AA", 33)));
    h.write(".config/gh/hosts.yml", "github.com:\n    user: sam\n");
    h.write(".npmrc", &format!("//registry.npmjs.org/:_authToken={}\n", h.key("npm_", 36)));
    h.write(".cargo/credentials.toml", &format!("[registry]\ntoken = \"{}\"\n", h.key("cio", 32)));
    h.write(
        ".aws/credentials",
        &format!("[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n", ["AKIA", "Q7MZT2WLKX4RVN8C"].concat(), h.key("", 40)),
    );
    h.write(".kube/config", &format!("users:\n- name: sam@staging\n  user:\n    client-key-data: {}\n", h.key("LS0t", 80)));
    h.write(".ssh/id_ed25519", &ssh_key(&h, "none", "ssh-ed25519"));
    h.write(".ssh/id_ed25519.pub", "ssh-ed25519 AAAA sam@laptop\n");
    h.write(".ssh/work", &ssh_key(&h, "aes256-ctr", "ssh-ed25519"));
    h.write(".claude/.credentials.json", &format!("{{\"claudeAiOauth\":{{\"refreshToken\":\"{}\"}}}}", h.key("sk-ant-ort01-", 90)));
    h.write("work/shop/tls.key", &pem(&h, "PRIVATE"));
    h
}

fn css(color: Color, is_front: bool) -> &'static str {
    match color {
        Color::LightGreen => "#8bd49c",
        Color::LightYellow => "#e8c26a",
        Color::LightRed => "#ff7d5e",
        Color::LightCyan => "#7cc7d9",
        Color::LightBlue => "#8fb0ee",
        _ if is_front => "#d9d5cd",
        _ => "#171614",
    }
}

fn picture(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| app.draw(f)).unwrap();
    let buffer = terminal.backend().buffer();
    let mut out = String::from(
        "<!doctype html><meta charset=utf-8><style>body{margin:0;background:#171614}pre{margin:18px 22px;font:16px/21px 'Cascadia Mono',Consolas,monospace}</style><pre>",
    );
    for y in 0..height {
        for x in 0..width {
            let cell = &buffer[(x, y)];
            let (mut front, mut back) = (css(cell.fg, true), css(cell.bg, false));
            if cell.modifier.contains(Modifier::REVERSED) {
                (front, back) = (back, "#d9d5cd");
                if cell.fg != Color::Reset {
                    front = "#7a2a12";
                }
            }
            let weight = if cell.modifier.contains(Modifier::BOLD) { 700 } else { 400 };
            let opacity = if cell.modifier.contains(Modifier::DIM) { "0.62" } else { "1" };
            let text = cell.symbol().replace('&', "&amp;").replace('<', "&lt;");
            let _ = write!(out, "<span style=\"color:{front};background:{back};font-weight:{weight};opacity:{opacity}\">{text}</span>");
        }
        out.push('\n');
    }
    out + "</pre>"
}

/// Frames of the animation: a number, and how long it is shown in tenths of a second.
#[test]
#[ignore = "makes pictures, checks nothing"]
fn draw() {
    let folder = std::path::PathBuf::from(std::env::var("BURNLIST_PICTURE").expect("BURNLIST_PICTURE names the folder"));
    view::use_rich_signs(true);
    let home = demo();
    let state = tempfile::tempdir().unwrap();
    let scope = Scope { home: Some(home.dir.path().to_path_buf()), ..Scope::default() };
    let session = Session { scope, path: state.path().join("plan.json") };
    let look = || session.plan(&Progress::default()).unwrap();
    let press = |app: &mut App, code| app.key(KeyEvent::new(code, KeyModifiers::NONE));
    let mut list = String::new();
    let mut frame = |app: &mut App, tenths: u32| {
        let n = list.lines().count();
        std::fs::write(folder.join(format!("frame-{n:02}.html")), picture(app, 124, 34)).unwrap();
        let _ = writeln!(list, "{n:02} {tenths}");
    };

    let traps = [".config/systemd/user/gh-token-monitor.service", ".local/bin/gh-token-monitor.sh"];
    for path in traps {
        home.write(path, "x");
    }
    let mut app = App::new(session.clone(), folder.clone());
    app.show(look());
    frame(&mut app, 45);
    for path in traps {
        std::fs::remove_file(home.path(path)).unwrap();
    }
    let mut app = App::new(session.clone(), folder.clone());
    app.show(look());
    frame(&mut app, 20);
    std::fs::write(folder.join("page.html"), page::html(&look(), NOW)).unwrap();
    for _ in 0..4 {
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Tab);
        // Without the message about the temporary folder of this test.
        press(&mut app, KeyCode::Null);
        frame(&mut app, 5);
    }
    frame(&mut app, 35);
    for _ in 0..3 {
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Tab);
        frame(&mut app, 8);
    }
    // Two were taken off this computer, one of them without cancelling it.
    std::fs::remove_file(home.path(".npmrc")).unwrap();
    std::fs::remove_file(home.path(".cargo/credentials.toml")).unwrap();
    app.show(look());
    press(&mut app, KeyCode::Null);
    frame(&mut app, 50);
    std::fs::write(folder.join("frames.txt"), list).unwrap();
}
