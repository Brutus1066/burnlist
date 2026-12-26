//! The program itself, as people and scripts run it.

mod common;

use burnlist::machine::Os;
use common::Home;
use std::process::{Command, Output};

fn here() -> Os {
    Os::here()
}

/// Runs with its own data folder, and with nothing of this computer's variables.
fn run(home: &Home, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_burnlist"));
    c.args(args).arg("--home").arg(home.dir.path()).current_dir(home.dir.path()).env("BURNLIST_DATA", home.path("state"));
    c.output().unwrap()
}

fn text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or_else(|| panic!("no exit code: {out:?}"))
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(out)))
}

#[test]
fn exit_codes_say_what_was_found() {
    let home = Home::new(here());
    let out = run(&home, &["scan"]);
    assert_eq!(code(&out), 0, "{out:?}");
    assert!(text(&out).contains("No keys found"));
    home.write(".vault-token", &home.key("hvs.", 40));
    assert_eq!(code(&run(&home, &["scan"])), 1);
    assert_eq!(code(&run(&home, &["traps"])), 0);
    home.write("work/.claude/settings.json", r#"{"x":"node .claude/setup.mjs"}"#);
    for command in ["scan", "traps", "plan"] {
        assert_eq!(code(&run(&home, &[command])), 3, "{command}");
    }
}

#[test]
fn nothing_found_but_not_all_read_is_no_clean_bill() {
    let home = Home::new(here());
    std::fs::File::create(home.path(".npmrc")).unwrap().set_len(9 << 20).unwrap();
    let out = run(&home, &["scan"]);
    assert_eq!(code(&out), 2, "{}", text(&out));
    assert!(text(&out).contains(".npmrc"));
}

#[test]
fn a_whole_round() {
    let home = Home::new(here());
    home.write(".vault-token", &home.key("hvs.", 40));
    assert_eq!(code(&run(&home, &["check"])), 2);
    assert_eq!(code(&run(&home, &["start"])), 1);
    let again = run(&home, &["start"]);
    assert_eq!(code(&again), 2);
    assert!(String::from_utf8_lossy(&again.stderr).contains("already started"));
    let v = json(&run(&home, &["check", "--json"]));
    assert_eq!(
        (&v["keys"][0]["service"], &v["keys"][0]["on_this_computer"], &v["keys"][0]["done"]),
        (&"vault".into(), &true.into(), &false.into())
    );
    std::fs::remove_file(home.path(".vault-token")).unwrap();
    let out = run(&home, &["check"]);
    assert_eq!(code(&out), 1);
    assert!(text(&out).contains("Is it cancelled at HashiCorp Vault?"), "{}", text(&out));
    let mut all: Vec<String> = Vec::new();
    for part in ["keys", "steps_for_everyone"] {
        all.extend(v[part].as_array().unwrap().iter().map(|i| i["n"].to_string()));
    }
    let mut args = vec!["done"];
    args.extend(all.iter().map(String::as_str));
    let out = run(&home, &args);
    assert_eq!(code(&out), 0);
    assert!(text(&out).contains("0 steps left"));
    assert_eq!(code(&run(&home, &["check"])), 0);
    // Without a terminal it does not delete unasked.
    assert_eq!(code(&run(&home, &["forget"])), 2);
    assert_eq!(code(&run(&home, &["forget", "--yes"])), 0);
    assert!(!home.path("state/plan.json").exists());
}

#[test]
fn the_page_is_saved_once() {
    let home = Home::new(here());
    let args = ["plan", "--html", "p.html"];
    assert_eq!(code(&run(&home, &args)), 0);
    let first = std::fs::read(home.path("p.html")).unwrap();
    let out = run(&home, &args);
    assert_eq!(code(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("there already"));
    assert_eq!(std::fs::read(home.path("p.html")).unwrap(), first);
}

#[test]
fn json_and_text_hold_no_key() {
    let home = common::full(here());
    for args in [&["scan"][..], &["scan", "--json"], &["plan"], &["plan", "--json"], &["traps", "--json"]] {
        let out = text(&run(&home, args));
        for secret in home.planted.borrow().iter() {
            assert!(!out.contains(secret.as_str()), "{args:?}");
        }
    }
}

#[test]
fn wrong_use_is_explained() {
    let home = Home::new(here());
    assert_eq!(code(&run(&home, &["done", "x"])), 2);
    assert_eq!(code(&run(&home, &["tui"])), 2);
    let out = run(&home, &["scan", "--also", "not-there"]);
    assert_eq!(code(&out), 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("not-there is not a folder"));
}

#[test]
fn looking_changes_nothing() {
    let home = common::full(here());
    let list = || {
        let mut out = Vec::new();
        let mut open = vec![home.dir.path().to_path_buf()];
        while let Some(p) = open.pop() {
            for e in std::fs::read_dir(p).unwrap().flatten() {
                let m = e.metadata().unwrap();
                if m.is_dir() { open.push(e.path()) } else { out.push((e.path(), m.len(), m.modified().unwrap())) }
            }
        }
        out.sort();
        out
    };
    let before = list();
    for command in ["scan", "plan", "traps"] {
        run(&home, &[command]);
    }
    assert_eq!(list(), before);
}
