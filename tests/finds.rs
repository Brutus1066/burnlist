//! Every known place is read on every system, and no key ever comes out.

mod common;

use burnlist::case::Case;
use burnlist::look::Scope;
use burnlist::machine::Os;
use burnlist::plan::Plan;
use burnlist::scan::Guard;
use burnlist::{page, view};
use common::{Home, NOW, full, ssh_key};

#[test]
fn finds_a_key_in_every_known_place_on_every_system() {
    for os in [Os::Linux, Os::Mac, Os::Windows] {
        let home = full(os);
        let seen = home.look();
        let found: Vec<(String, String)> = seen.scan.keys.iter().map(|k| (k.service.to_string(), k.label.clone())).collect();
        let missing: Vec<_> = home
            .wanted
            .borrow()
            .iter()
            .filter(|(s, l)| !found.iter().any(|(fs, fl)| fs == s && fl.starts_with(l.as_str())))
            .cloned()
            .collect();
        assert!(missing.is_empty(), "{os:?}: not found: {missing:#?}\nfound: {found:#?}");
        let extra: Vec<_> =
            found.iter().filter(|(s, l)| !home.wanted.borrow().iter().any(|(ws, wl)| ws == s && l.starts_with(wl.as_str()))).collect();
        assert!(extra.is_empty(), "{os:?}: found without reason: {extra:#?}");
        assert_eq!(found.len(), home.wanted.borrow().len(), "{os:?}");
        assert!(seen.scan.trouble.is_empty(), "{os:?}: {:?}", seen.scan.trouble);
        assert_eq!(
            (seen.scan.left_out.expired, seen.scan.left_out.hardware, seen.scan.left_out.local, seen.scan.left_out.placeholders),
            (1, 1, 2, 1),
            "{os:?}"
        );
        assert!(seen.traps.found.is_empty());
        let emails: Vec<_> = seen.scan.learned.emails.iter().map(String::as_str).collect();
        assert_eq!(emails, ["bob@shop.net", "bob@work.net"]);
        let servers: Vec<_> = seen.scan.learned.servers.iter().map(String::as_str).collect();
        assert_eq!(servers, ["10.0.0.7", "git.shop.net", "web1.shop.net", "web2.shop.net"]);
    }
}

/// Any eight letters of a planted key in the output count as a leak.
fn leaks(text: &str, planted: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for secret in planted {
        let start = secret.find('_').or_else(|| secret.rfind('-')).map_or(0, |i| i + 1).min(secret.len().saturating_sub(12));
        let body: Vec<char> = secret[start..].chars().collect();
        if body.windows(8).any(|w| text.contains(&w.iter().collect::<String>())) {
            out.push(secret.clone());
        }
    }
    out
}

#[test]
fn no_output_and_no_saved_file_holds_any_part_of_a_key() {
    for os in [Os::Linux, Os::Windows] {
        let home = full(os);
        let seen = home.look();
        let plan = Plan::fresh(seen.scan, seen.traps);
        let case = Case::start(&plan, Scope::default(), NOW).unwrap();
        let mut texts = vec![
            ("scan", view::paint(&view::inventory(&plan, 100))),
            ("plan", view::paint(&view::plan(&plan, 100))),
            ("page", page::html(&plan, NOW)),
            ("saved plan", serde_json::to_string(&case).unwrap()),
            ("debug", format!("{:?}", plan.keys)),
            ("items", serde_json::to_string(&plan.items).unwrap()),
        ];
        for item in &plan.items {
            texts.push(("detail", view::paint(&view::detail(item, true, 80))));
        }
        for (name, text) in texts {
            // Words are written one by one, each in its colour.
            let plain = anstream_strip(&text);
            let found = leaks(&plain, &home.planted.borrow());
            assert!(found.is_empty(), "{name} on {os:?} shows {found:?}");
        }
    }
}

fn anstream_strip(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn a_key_pasted_where_a_name_belongs_is_not_shown() {
    let home = Home::new(Os::Linux);
    let key = home.key("ghp_", 36);
    let password = home.key("pw", 20);
    home.write(".netrc", &format!("machine {key} login {password} password {password}\n"));
    home.write(".aws/credentials", &format!("[{key}]\naws_secret_access_key = {}\n", home.key("", 40)));
    let seen = home.look();
    assert!(!seen.scan.keys.is_empty());
    for k in &seen.scan.keys {
        assert!(leaks(&k.label, &home.planted.borrow()).is_empty(), "{}", k.label);
    }
}

#[test]
fn one_key_in_several_places_is_one_step() {
    let home = Home::new(Os::Linux);
    let key = home.key("ghp_", 36);
    home.write("a/.env", &format!("SOME_TOKEN={key}\nAGAIN={key}\n"));
    home.write("b/.env", &format!("# old\nGITHUB_TOKEN='{key}'\n"));
    home.write(".git-credentials", &format!("https://bob:{key}@github.com\n"));
    let keys = home.look().scan.keys;
    assert_eq!(keys.len(), 1);
    let places: Vec<String> = keys[0].places.iter().map(|p| view::place(p).replace('\\', "/")).collect();
    assert_eq!(places, ["~/.git-credentials:1", "~/a/.env:1", "~/b/.env:2"]);
}

#[test]
fn variables_are_read_and_a_moved_file_is_followed() {
    let mut home = Home::new(Os::Linux);
    let token = home.key("ghp_", 36);
    home.vars.insert("GH_TOKEN".into(), token);
    home.vars.insert("PATH".into(), "/usr/bin".into());
    home.write("elsewhere/npmrc", &format!("//registry.npmjs.org/:_authToken={}\n", home.key("npm_", 36)));
    home.vars.insert("NPM_CONFIG_USERCONFIG".into(), home.path("elsewhere/npmrc").display().to_string());
    let keys = home.look().scan.keys;
    let got: Vec<_> = keys.iter().map(|k| (k.service, k.places[0].path.replace('\\', "/"))).collect();
    assert_eq!(got, [("github", "variable GH_TOKEN".to_string()), ("npm", "~/elsewhere/npmrc".to_string())]);
}

#[test]
fn a_token_in_place_of_the_user_name_is_found() {
    let home = Home::new(Os::Linux);
    home.write(
        "p/.git/config",
        &format!(
            "[remote \"origin\"]\n\turl = https://{}@git.shop.net/p.git\n[remote \"b\"]\n\turl = https://bob@git.shop.net/p.git\n",
            home.hex("a1", 38)
        ),
    );
    let keys = home.look().scan.keys;
    assert_eq!(keys.iter().map(|k| (k.service, k.label.as_str())).collect::<Vec<_>>(), [("git", "token at git.shop.net")]);
}

#[test]
fn settings_about_tokens_and_presentations_are_not_keys() {
    let home = Home::new(Os::Linux);
    home.write(
        ".config/Code/User/settings.json",
        r#"{"editor.tokenStyle":"italic","auth.password":"ask me","x.apiKeyPrompt":"always","workbench.tokenColor":"red"}"#,
    );
    home.write("talks/plan.key", &"x".repeat(100_000));
    let scan = home.look().scan;
    assert!(scan.keys.is_empty() && scan.trouble.is_empty(), "{scan:?}");
}

#[cfg(unix)]
#[test]
fn a_link_into_a_dotfiles_folder_is_one_place() {
    let home = Home::new(Os::Linux);
    home.write("dotfiles/.npmrc", &format!("//registry.npmjs.org/:_authToken={}\n", home.key("npm_", 36)));
    std::os::unix::fs::symlink(home.path("dotfiles/.npmrc"), home.path(".npmrc")).unwrap();
    let keys = home.look().scan.keys;
    assert_eq!((keys.len(), keys[0].places.len()), (1, 1));
}

#[test]
fn a_file_with_a_broken_format_is_named_and_still_searched() {
    let home = Home::new(Os::Linux);
    home.write(".docker/config.json", &format!("{{ \"auths\": {{ broken {} ", home.key("dckr_pat_", 27)));
    home.write(".kube/config", "a: [1,\nb: }");
    let scan = home.look().scan;
    assert_eq!(scan.keys.len(), 1);
    assert_eq!(scan.trouble.len(), 2);
    assert!(scan.trouble[0].reason.contains("format"));
}

#[test]
fn windows_text_with_two_bytes_a_letter_is_read() {
    let home = Home::new(Os::Windows);
    let text = format!("API_KEY={}\r\n", home.key("x", 30));
    let wide: Vec<u8> = [0xff, 0xfe].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    std::fs::create_dir_all(home.path("p")).unwrap();
    std::fs::write(home.path("p/.env"), wide).unwrap();
    assert_eq!(home.look().scan.keys.len(), 1);
}

#[test]
fn a_passphrase_is_noticed() {
    let home = Home::new(Os::Linux);
    home.write(".ssh/a", &ssh_key(&home, "aes256-ctr", "ssh-ed25519"));
    home.write(".ssh/b", &ssh_key(&home, "none", "ssh-ed25519"));
    let keys = home.look().scan.keys;
    assert_eq!(keys.iter().map(|k| k.guard).collect::<Vec<_>>(), [Guard::Plain, Guard::Passphrase]);
}

#[test]
fn logs_of_ai_tools_are_searched_only_when_asked() {
    let home = Home::new(Os::Linux);
    home.write(".claude/projects/x/1.jsonl", &format!("{{\"text\":\"TOKEN={}\\nnext\"}}\n", home.key("npm_", 36)));
    assert!(home.look().scan.keys.is_empty());
    let scope = Scope { chats: true, ..Scope::default() };
    assert_eq!(home.look_with(&scope).scan.keys.len(), 1);
}

#[cfg(unix)]
#[test]
fn a_closed_folder_or_file_is_named_and_links_are_not_followed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let home = Home::new(Os::Linux);
    home.write("shut/.env", "A=1");
    home.write("open/.env", &format!("API_KEY={}\n", home.key("x", 30)));
    symlink(home.path("open"), home.path("again")).unwrap();
    symlink(home.dir.path(), home.path("open/loop")).unwrap();
    std::fs::set_permissions(home.path("shut"), std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads everything.
    let is_root = std::fs::read_dir(home.path("shut")).is_ok();
    let scan = home.look().scan;
    std::fs::set_permissions(home.path("shut"), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(scan.keys.len(), 1);
    assert_eq!(scan.keys[0].places.len(), 1);
    assert_eq!(scan.trouble.len(), usize::from(!is_root));
}
