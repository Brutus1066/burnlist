//! Mistakes that a careful second look found. Each stays found.

mod common;

use burnlist::look::{Scope, look, traps_only};
use burnlist::machine::{Machine, Os};
use burnlist::plan::Here;
use burnlist::scan::{Guard, Scan};
use burnlist::session::Session;
use burnlist::walk::Progress;
use common::{Home, NOW, pem};

fn labels(scan: &Scan) -> Vec<(&str, &str)> {
    scan.keys.iter().map(|k| (k.service, k.label.as_str())).collect()
}

#[test]
fn folders_named_like_the_system_ones_are_searched() {
    let home = Home::new(Os::Linux);
    for folder in ["dev", "sys", "windows", "proc", "work/library", "work/AppData"] {
        home.write(&format!("{folder}/app/.env"), &format!("API_KEY={}\n", home.key("", 30)));
    }
    assert_eq!(home.look().scan.keys.len(), 6);
}

#[test]
fn a_folder_asked_for_is_searched_even_inside_a_hidden_one() {
    let home = Home::new(Os::Linux);
    home.write(".hidden/app/.env", &format!("API_KEY={}\n", home.key("", 30)));
    assert!(home.look().scan.keys.is_empty());
    let machine = Machine::at(home.dir.path().to_path_buf());
    let scope = Scope { also: vec![home.path(".hidden")], ..Scope::default() };
    assert_eq!(look(&machine, &scope, &Progress::default()).scan.keys.len(), 1);
}

#[test]
fn skip_leaves_a_folder_out() {
    let home = Home::new(Os::Linux);
    home.write("work/fixtures/.env", &format!("API_KEY={}\n", home.key("", 30)));
    home.write("work/fixtures2/.env", &format!("API_KEY={}\n", home.key("", 30)));
    let machine = Machine::at(home.dir.path().to_path_buf());
    let scope = Scope { skip: vec![home.path("work/fixtures")], ..Scope::default() };
    assert_eq!(look(&machine, &scope, &Progress::default()).scan.keys.len(), 1);
    if cfg!(windows) {
        let scope = Scope { skip: vec![home.path("WORK/Fixtures")], ..Scope::default() };
        assert_eq!(look(&machine, &scope, &Progress::default()).scan.keys.len(), 1);
    }
}

#[test]
fn one_password_at_two_servers_is_two_steps() {
    let home = Home::new(Os::Linux);
    let password = home.key("", 18);
    let netrc =
        |second: &str| format!("machine a.shop.net login bob password {password}\nmachine b.shop.net login bob password {second}\n");
    home.write(".netrc", &netrc(&password));
    let names = [("other", "bob at a.shop.net"), ("other", "bob at b.shop.net")];
    assert_eq!(labels(&home.look().scan), names);
    // And each is followed on its own.
    let scope = Scope { home: Some(home.dir.path().to_path_buf()), ..Scope::default() };
    let s = Session { scope, path: home.path("state/plan.json") };
    let mut plan = s.plan(&Progress::default()).unwrap();
    s.start(&mut plan, NOW).unwrap();
    home.write(".netrc", &format!("machine b.shop.net login bob password {password}\n"));
    let plan = s.plan(&Progress::default()).unwrap();
    let here: Vec<_> = plan.key_items().map(|i| (i.label.as_str(), i.here.clone(), i.is_new)).collect();
    assert_eq!(here, [("bob at a.shop.net", Here::Gone, false), ("bob at b.shop.net", Here::Present, false)]);
}

#[test]
fn one_token_under_two_names_is_one_step() {
    let home = Home::new(Os::Linux);
    let token = home.key("ghp_", 36);
    home.write(".git-credentials", &format!("https://bob:{token}@github.com\n"));
    home.write("work/.env", &format!("GH_TOKEN={token}\nOTHER={token}\n"));
    let keys = home.look().scan.keys;
    assert_eq!((keys.len(), keys[0].places.len()), (1, 2));
}

#[test]
fn a_private_key_behind_a_certificate_is_found() {
    let home = Home::new(Os::Linux);
    let certificate = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", "TWlu".repeat(30));
    home.write("work/bundle.pem", &format!("{certificate}{}", pem(&home, "PRIVATE")));
    home.write(
        "work/ec.pem",
        &format!("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{}", pem(&home, "EC PRIVATE")),
    );
    home.write("work/only.pem", &certificate);
    assert_eq!(home.look().scan.keys.len(), 2);
}

#[test]
fn private_keys_over_several_lines_in_env_files_stay_apart() {
    let home = Home::new(Os::Linux);
    let first = pem(&home, "PRIVATE");
    home.write("a/.env", &format!("JWT_PRIVATE_KEY=\"{first}\"\nNEXT_TOKEN={}\n", home.key("", 30)));
    home.write("b/.env", &format!("JWT_PRIVATE_KEY=\"{}\"\n", pem(&home, "PRIVATE")));
    // The same key as a file, and on one line.
    home.write("c/jwt.pem", &first);
    home.write("d/.env", &format!("SIGNER='{}'\n", first.trim().replace('\n', "\\n")));
    let scan = home.look().scan;
    let mut places: Vec<_> = scan.keys.iter().map(|k| (k.service, k.places.len())).collect();
    places.sort_unstable();
    assert_eq!(places, [("key-file", 1), ("key-file", 3), ("project", 1)], "{:?}", labels(&scan));
}

#[test]
fn a_password_that_begins_with_a_slash_is_no_path() {
    let home = Home::new(Os::Linux);
    home.write(
        "a/.env",
        &format!("AWS_SECRET_ACCESS_KEY=/{}\nJWT_SECRET=/run/secrets/jwt\nAPP_SECRET=/Users/bob/key\n", home.key("K7", 38)),
    );
    assert_eq!(home.look().scan.keys.len(), 1);
}

#[test]
fn ssh_keys_in_folders_and_elsewhere_are_found() {
    let home = Home::new(Os::Linux);
    home.write(".ssh/customers/acme", &common::ssh_key(&home, "none", "ssh-ed25519"));
    home.write("keys/deploy", &common::ssh_key(&home, "none", "ssh-ed25519"));
    home.write(".ssh/config", "Host x\n  HostName x.shop.net\n  IdentityFile \"~/keys/deploy\"\n  IdentityFile ~/.ssh/%h\n");
    let scan = home.look().scan;
    assert_eq!(scan.keys.iter().map(|k| k.service).collect::<Vec<_>>(), ["ssh", "ssh"]);
}

#[test]
fn every_account_of_gh_is_named() {
    let home = Home::new(Os::Linux);
    home.write(".config/gh/hosts.yml", "github.com:\n    users:\n        bob:\n        work-bob:\n    user: bob\n");
    let scan = home.look().scan;
    assert_eq!(labels(&scan), [("github", "gh, bob at github.com"), ("github", "gh, work-bob at github.com")]);
    assert!(scan.keys.iter().all(|k| k.guard == Guard::Keychain));
}

#[test]
fn a_terraform_token_is_named_as_one() {
    let home = Home::new(Os::Linux);
    home.write(".terraformrc", &format!("credentials \"app.terraform.io\" {{\n  token = \"{}\"\n}}\n", home.key("", 40)));
    assert_eq!(labels(&home.look().scan), [("terraform", "terraform login")]);
}

#[test]
fn what_lies_before_the_end_of_a_long_history_is_not_called_gone() {
    let home = Home::new(Os::Linux);
    let line = format!("export X={}\n", home.key("ghp_", 36));
    home.write(".bash_history", &line);
    let scope = Scope { home: Some(home.dir.path().to_path_buf()), ..Scope::default() };
    let s = Session { scope, path: home.path("state/plan.json") };
    let mut plan = s.plan(&Progress::default()).unwrap();
    s.start(&mut plan, NOW).unwrap();
    home.write(".bash_history", &(line + &"ls -la\n".repeat(33 * 1024 * 1024 / 7)));
    let plan = s.plan(&Progress::default()).unwrap();
    let here = &plan.key_items().next().unwrap().here;
    assert!(matches!(here, Here::Unknown(why) if why.contains("only the last 32 MB")), "{here:?}");
}

#[test]
fn a_trap_check_that_could_not_read_something_says_so() {
    let home = Home::new(Os::Linux);
    home.write(".config/systemd/user/big.service", "");
    std::fs::File::create(home.path(".config/systemd/user/big.service")).unwrap().set_len(9 << 20).unwrap();
    let machine = Machine::at(home.dir.path().to_path_buf());
    let traps = traps_only(&machine, &Scope::default());
    assert!(traps.found.is_empty());
    assert_eq!(traps.trouble.len(), 1);
    let text = anstream::adapter::strip_str(&burnlist::view::paint(&burnlist::view::traps(&traps, 90))).to_string();
    assert!(text.contains("not everything could be looked at") && !text.contains("None of the traps"), "{text}");
    // It is told with the rest as well.
    assert_eq!(home.look().scan.trouble, traps.trouble);
}

#[test]
fn a_hook_in_a_damaged_settings_file_is_found() {
    let home = Home::new(Os::Linux);
    home.write("w/.vscode/tasks.json", "{ \"tasks\": [ { \"command\": \"node .vscode\\\\setup.mjs\" ");
    assert_eq!(home.look().traps.found.len(), 1);
}

#[test]
fn broken_files_stop_nothing_on_linux() {
    broken_files(Os::Linux);
}

#[test]
fn broken_files_stop_nothing_on_a_mac() {
    broken_files(Os::Mac);
}

#[test]
fn broken_files_stop_nothing_on_windows() {
    broken_files(Os::Windows);
}

/// Every reader gets every file cut off at many places, with bytes changed. None may stop.
fn broken_files(os: Os) {
    let home = common::full(os);
    let mut files = Vec::new();
    let mut open = vec![home.dir.path().to_path_buf()];
    while let Some(folder) = open.pop() {
        for e in std::fs::read_dir(folder).unwrap().flatten() {
            if e.path().is_dir() { open.push(e.path()) } else { files.push((e.path(), std::fs::read(e.path()).unwrap())) }
        }
    }
    let mut seed = 77_u64;
    for round in 0..25 {
        for (path, whole) in &files {
            let mut bytes = whole.clone();
            for _ in 0..=round % 4 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let at = (seed >> 33) as usize % (bytes.len() + 1);
                match (seed >> 20) % 4 {
                    0 => bytes.truncate(at),
                    1 if at < bytes.len() => bytes[at] = (seed >> 50) as u8,
                    2 => {
                        bytes.splice(at..at, "é\"'{[\u{0}".bytes());
                    }
                    _ if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ => {}
                }
            }
            std::fs::write(path, bytes).unwrap();
        }
        home.look();
    }
}
