//! Keeping progress: what was cancelled, what is gone, what is new.

mod common;

use burnlist::case::Case;
use burnlist::look::Scope;
use burnlist::machine::Os;
use burnlist::plan::{Here, Plan};
use burnlist::session::Session;
use burnlist::walk::Progress;
use common::{Home, NOW};
use std::path::PathBuf;

fn session(home: &Home) -> Session {
    let scope = Scope { home: Some(home.dir.path().to_path_buf()), ..Scope::default() };
    Session { scope, path: home.path("state/plan.json") }
}

fn look(s: &Session) -> Plan {
    s.plan(&Progress::default()).unwrap()
}

fn find<'a>(plan: &'a Plan, service: &str) -> &'a burnlist::plan::Item {
    plan.items.iter().find(|i| i.service == service).unwrap()
}

#[test]
fn follows_a_key_from_found_to_gone() {
    let home = Home::new(Os::Linux);
    let (old, new) = (home.key("npm_", 36), home.key("npm_", 36));
    let line = |key: &str| format!("//registry.npmjs.org/:_authToken={key}\n");
    home.write(".npmrc", &line(&old));
    home.write("a/.npmrc", &line(&old));
    home.write("a/.env", &format!("API_KEY={}\n", home.key("x", 30)));
    let s = session(&home);

    let mut plan = look(&s);
    let n = find(&plan, "npm").n;
    assert!(plan.started.is_none());
    s.start(&mut plan, NOW).unwrap();
    assert!(s.start(&mut plan, NOW).unwrap_err().contains("already"));

    // Nothing happened yet: the same keys, the same numbers, none new.
    let plan = look(&s);
    assert_eq!((find(&plan, "npm").n, &find(&plan, "npm").here, plan.items.iter().any(|i| i.is_new)), (n, &Here::Present, false));

    // Taken out of one of two files: still here.
    home.write("a/.npmrc", "");
    let plan = look(&s);
    assert_eq!((&find(&plan, "npm").here, find(&plan, "npm").places.len()), (&Here::Present, 1));

    // Replaced: the old one is gone, but that does not cancel it, and the other is new.
    home.write(".npmrc", &line(&new));
    let plan = look(&s);
    let npm: Vec<_> = plan.items.iter().filter(|i| i.service == "npm").map(|i| (i.n == n, i.here.clone(), i.is_new, i.is_done)).collect();
    assert_eq!(npm, [(true, Here::Gone, false, false), (false, Here::Present, true, false)]);
    let count = plan.items.len();

    // The new one is added once.
    assert_eq!(look(&s).items.len(), count);

    s.mark(&[n], true, NOW + 5).unwrap();
    let plan = look(&s);
    assert!(plan.items.iter().find(|i| i.n == n).unwrap().is_done);
    assert_eq!(plan.left(), count - 1);
    s.mark(&[n], false, NOW + 6).unwrap();
    assert_eq!(look(&s).left(), count);
}

#[test]
fn a_wrong_number_changes_nothing() {
    let home = Home::new(Os::Linux);
    let s = session(&home);
    assert!(s.mark(&[1], true, NOW).unwrap_err().contains("no plan"));
    let mut plan = look(&s);
    s.start(&mut plan, NOW).unwrap();
    assert!(s.mark(&[1, 99], true, NOW).unwrap_err().contains("no step 99"));
    assert_eq!(look(&s).left(), plan.items.len());
    let all: Vec<usize> = plan.items.iter().map(|i| i.n).collect();
    s.mark(&all, true, NOW).unwrap();
    assert!(look(&s).is_finished());
}

#[test]
fn a_file_that_cannot_be_read_is_not_called_gone() {
    let home = Home::new(Os::Linux);
    home.write("a/.npmrc", &format!("//registry.npmjs.org/:_authToken={}\n", home.key("npm_", 36)));
    let s = session(&home);
    let mut plan = look(&s);
    s.start(&mut plan, NOW).unwrap();
    // Too big to be a settings file, so it is not read.
    let file = std::fs::File::create(home.path("a/.npmrc")).unwrap();
    file.set_len(9 * 1024 * 1024).unwrap();
    let plan = look(&s);
    assert!(matches!(&find(&plan, "npm").here, Here::Unknown(why) if why.contains("too big")));
}

#[test]
fn a_passphrase_on_an_ssh_key_is_seen_as_the_same_key() {
    let home = Home::new(Os::Linux);
    let plain = common::ssh_key(&home, "none", "ssh-ed25519");
    home.write(".ssh/id_ed25519", &plain);
    let s = session(&home);
    let mut plan = look(&s);
    s.start(&mut plan, NOW).unwrap();
    // The same public half, now with a cipher.
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let body = plain.lines().nth(1).unwrap();
    let bytes = engine.decode(body).unwrap();
    let rest = &bytes[b"openssh-key-v1\0".len() + 4 + 4..];
    let locked = [b"openssh-key-v1\0".to_vec(), common::field(b"aes256-ctr"), rest.to_vec()].concat();
    home.write(".ssh/id_ed25519", &plain.replace(body, &engine.encode(locked)));
    let plan = look(&s);
    let keys: Vec<_> = plan.key_items().map(|i| (i.here.clone(), i.guard.text(), i.is_new)).collect();
    assert_eq!(keys, [(Here::Present, "has a passphrase", false)]);
}

#[test]
fn the_plan_goes_from_stopping_to_rebuilding() {
    let home = common::full(Os::Linux);
    let seen = home.look();
    let plan = Plan::fresh(seen.scan, seen.traps);
    let steps: Vec<_> = plan.items.iter().map(|i| i.about().step).collect();
    assert!(steps.is_sorted());
    assert_eq!(plan.items.iter().map(|i| i.n).collect::<Vec<_>>(), (1..=plan.items.len()).collect::<Vec<_>>());
    let ids: Vec<_> = plan.items.iter().map(|i| i.service.as_str()).collect();
    assert_eq!(&ids[..5], ["do-offline", "do-email", "do-passwords", "do-browser", "github"]);
    assert_eq!(ids.last(), Some(&"do-rebuild"));
    // Every key has a step.
    assert_eq!(plan.key_items().count(), plan.keys.len());
}

#[test]
fn a_damaged_or_newer_file_is_never_overwritten() {
    let home = Home::new(Os::Linux);
    let s = session(&home);
    for (text, word) in [("{", "damaged"), ("[]", "damaged"), ("{\"format\":9}", "newer"), ("{\"format\":1}", "damaged"), ("", "damaged")] {
        home.write("state/plan.json", text);
        let error = s.plan(&Progress::default()).err().unwrap();
        assert!(error.contains(word), "{error}");
        assert!(s.mark(&[1], true, NOW).is_err());
        assert!(Session::open(Scope::default(), s.path.clone()).is_err());
        assert_eq!(std::fs::read_to_string(&s.path).unwrap(), text);
    }
}

#[test]
fn a_started_plan_keeps_looking_where_it_looked() {
    let home = Home::new(Os::Linux);
    let s = session(&home);
    let mut plan = look(&s);
    s.start(&mut plan, NOW).unwrap();
    assert_eq!(Session::open(Scope::default(), s.path.clone()).unwrap().scope, s.scope);
    assert_eq!(Session::open(s.scope.clone(), s.path.clone()).unwrap().scope, s.scope);
    let other = Scope { also: vec![PathBuf::from("/x")], ..Scope::default() };
    assert!(Session::open(other, s.path.clone()).err().unwrap().contains("forget"));
}

#[test]
fn saving_leaves_no_other_file_and_is_private() {
    let home = Home::new(Os::Linux);
    let s = session(&home);
    let mut plan = look(&s);
    s.start(&mut plan, NOW).unwrap();
    s.mark(&[1], true, NOW).unwrap();
    let names: Vec<_> = std::fs::read_dir(home.path("state")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, ["plan.json"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&s.path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(Case::load(&s.path).unwrap().is_some());
}
