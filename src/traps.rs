//! Looks for programs that wait for a stolen key to be cancelled and then delete your files,
//! and for the hooks that worms leave in projects. Read-only: it shows how to remove them.
//!
//! Names are from the reports in `SOURCES`, read on 2026-12-26.

use crate::formats;
use crate::machine::{self, Machine, Os, Read, clean};
use crate::scan::Trouble;
use regex::Regex;
use serde::Serialize;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Newest report that the list knows about.
pub const LIST_DATE: &str = "2026-12-26";

pub const SOURCES: &[&str] = &[
    "https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised",
    "https://checkmarx.com/zero-post/mini-shai-hulud-in-tensorlake-a-token-monitor-that-can-wipe-your-home-directory/",
    "https://www.stepsecurity.io/blog/tensorlake-npm-compromised-hostage-token-worm",
    "https://safedep.io/blog/testmetest-npm-worm-miasma-variant",
    "https://blog.ostorlab.co/testmetest-npm-worm-github-repos.html",
    "https://www.elastic.co/security-labs/threat-command/shai-hulud-chaindrop-npm-supply-chain",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Danger {
    /// Deletes files when a key is cancelled.
    Wiper,
    /// Runs the thief's commands.
    Backdoor,
    /// Starts the worm again when a project is opened.
    Hook,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Trap {
    pub danger: Danger,
    pub title: String,
    pub places: Vec<String>,
    /// The commands or steps that remove it.
    pub clear: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Traps {
    pub found: Vec<Trap>,
    /// What could not be looked at.
    pub trouble: Vec<Trouble>,
}

/// Programs known from the reports: danger, name, what it does.
const PROGRAMS: [(Danger, &str, &str); 3] = [
    (Danger::Wiper, "gh-token-monitor", "deletes your home folder when the stolen GitHub token stops working"),
    (Danger::Wiper, "net-health-checker", "deletes your home folder when the stolen GitHub token stops working"),
    (Danger::Backdoor, "pkg-runtime", "fetches commands from the thief every hour"),
];

const OFFLINE: &str = "Take the computer off the network, and copy the files you cannot lose to a drive.";

pub fn look(m: &Machine, projects: &[PathBuf]) -> Traps {
    let mut out = Traps::default();
    for (danger, name, does) in PROGRAMS {
        if let Some(trap) = program(m, danger, name, does, &mut out) {
            out.found.push(trap);
        }
    }
    autostart(m, &mut out);
    hooks(m, projects, &mut out);
    out.trouble.sort();
    out.trouble.dedup();
    out.found.sort_by(|a, b| a.danger.cmp(&b.danger).then_with(|| a.title.cmp(&b.title)));
    out
}

impl Traps {
    fn note(&mut self, m: &Machine, path: &Path, reason: String) {
        self.trouble.push(Trouble { path: m.show(path), reason });
    }

    fn exists(&mut self, m: &Machine, path: &Path) -> bool {
        // A link that leads nowhere is still a trace.
        match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(e) => {
                if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
                    self.note(m, path, machine::reason(&e));
                }
                false
            }
        }
    }

    fn read(&mut self, m: &Machine, path: &Path) -> Option<String> {
        match machine::read(path) {
            Read::Text(text) | Read::End(text, _) => Some(text),
            Read::Missing => None,
            Read::Skipped(reason) => {
                self.note(m, path, reason);
                None
            }
        }
    }
}

fn program(m: &Machine, danger: Danger, name: &str, does: &str, out: &mut Traps) -> Option<Trap> {
    let mut paths = Vec::new();
    let mut clear = vec![OFFLINE.to_string()];
    match m.os {
        Os::Linux => {
            paths.push(m.config(&format!("systemd/user/{name}.service")));
            clear.push(format!("systemctl --user disable --now {name}.service"));
        }
        Os::Mac => {
            // Only one report gives the whole file name, so any name with it in counts.
            let folder = m.at_home("Library/LaunchAgents");
            let list = std::fs::read_dir(&folder).into_iter().flatten().flatten().map(|e| e.path());
            for path in list.filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().contains(name))) {
                clear.push(format!("launchctl bootout gui/$(id -u) {}", quoted(&m.show(&path))));
                paths.push(path);
            }
        }
        Os::Windows => {
            paths.push(m.local(name));
            // On another computer's disk: Users\\name lies next to Windows.
            let beside = || m.home.parent().and_then(Path::parent).map(|root| root.join("Windows"));
            if let Some(root) = m.var_path("SystemRoot").or_else(beside) {
                paths.push(machine::join(&root, &format!("System32/Tasks/{name}")));
            }
            clear.push(format!("Stop-ScheduledTask -TaskName {name}"));
            clear.push(format!("Unregister-ScheduledTask -TaskName {name} -Confirm:$false"));
        }
    }
    if m.os != Os::Windows {
        paths.push(m.at_home(&format!(".local/bin/{name}.sh")));
        paths.push(m.config(name));
        if name == "pkg-runtime" {
            paths.push(m.at_home(".local/share/runtimes/sync.py"));
        }
    }
    let places: Vec<String> = paths.iter().filter(|p| out.exists(m, p)).map(|p| m.show(p)).collect();
    if places.is_empty() {
        return None;
    }
    clear.push("Then delete the files listed above.".into());
    clear.push("Restart the computer, still offline, and run burnlist traps again.".into());
    Some(Trap { danger, title: format!("{name}: {does}"), places, clear })
}

/// Asks GitHub and deletes a home folder: no honest start-up program does both.
static ASKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"api\.github\.com").unwrap());
static DELETES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\brm\s+(?:-[a-z]+\s+)+["']?(?:~|\$\{?HOME\}?)/?["']?\s*(?:$|[;&|\n])|Remove-Item[^\n;|]*(?:\$HOME|\$env:USERPROFILE)["']?\s*(?:$|[\s;|])|rmtree\([^)\n]*(?:expanduser\(["']~["']\)|Path\.home\(\)|environ\[["']HOME["']\])"#,
    )
    .unwrap()
});

fn is_revoke_wiper(text: &str) -> bool {
    ASKS.is_match(text) && DELETES.is_match(text)
}

/// Programs started at login, under any name.
fn autostart(m: &Machine, out: &mut Traps) {
    let folders = match m.os {
        Os::Linux => vec![m.config("systemd/user"), m.config("autostart")],
        Os::Mac => vec![m.at_home("Library/LaunchAgents")],
        Os::Windows => vec![m.roaming("Microsoft/Windows/Start Menu/Programs/Startup")],
    };
    for folder in folders {
        let list = match std::fs::read_dir(&folder) {
            Ok(list) => list,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                out.note(m, &folder, machine::reason(&e));
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = list.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        paths.sort();
        for path in paths {
            let Some(text) = out.read(m, &path) else { continue };
            // The file itself, and the scripts it starts.
            let mut bad: Vec<PathBuf> = if is_revoke_wiper(&text) { vec![path.clone()] } else { Vec::new() };
            for script in scripts(m, &text) {
                // A program is no script, and may be big.
                if out.read(m, &script).is_some_and(|inner| is_revoke_wiper(&inner)) {
                    bad.push(path.clone());
                    bad.push(script);
                }
            }
            bad.dedup();
            let places: Vec<String> = bad.iter().map(|p| m.show(p)).collect();
            // Found by name already?
            if places.is_empty() || out.found.iter().any(|t| places.iter().any(|p| t.places.contains(p))) {
                continue;
            }
            let name = path.file_name().map(|n| clean(&n.to_string_lossy())).unwrap_or_default();
            let stop = match m.os {
                Os::Linux => format!("systemctl --user disable --now {}", quoted(&name)),
                Os::Mac => format!("launchctl bootout gui/$(id -u) {}", quoted(&m.show(&path))),
                Os::Windows => "End its process in Task Manager.".into(),
            };
            out.found.push(Trap {
                danger: Danger::Wiper,
                title: format!("{name} starts at login, asks GitHub something and contains a command that deletes your home folder"),
                places,
                clear: vec![
                    OFFLINE.into(),
                    stop,
                    "Then delete the files listed above, after keeping a copy as evidence.".into(),
                    "Restart the computer, still offline, and run burnlist traps again.".into(),
                ],
            });
        }
    }
}

/// A name from a file goes into a command that someone may paste: nothing but plain letters
/// stays outside quotes.
fn quoted(name: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | '~' | '@');
    if name.chars().all(is_plain) { name.to_string() } else { format!("'{}'", name.replace('\'', r"'\''")) }
}

/// Paths of files named in a unit, a plist or a script.
fn scripts(m: &Machine, text: &str) -> Vec<PathBuf> {
    let home = m.home.to_string_lossy().into_owned();
    let mut out: Vec<PathBuf> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '=' | ';'))
        .map(|w| w.replace("%h", &home).replace("${HOME}", &home).replace("$HOME", &home))
        .map(|w| match w.strip_prefix("~/") {
            Some(rest) => m.at_home(rest),
            None => PathBuf::from(w),
        })
        .filter(|p| p.is_absolute() && p.starts_with(&m.home) && p.is_file())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Files that the worms put into repositories, started by an editor or an AI tool.
const DROPPERS: [&str; 8] = [
    ".claude/setup.mjs",
    ".vscode/setup.mjs",
    ".github/init.js",
    ".github/init.ps1",
    ".vscode/math_init.js",
    ".claude/router_runtime.js",
    ".claude/math_init.js",
    ".vscode/router_runtime.js",
];

/// Names that honest projects use too. The worm's own file is several megabytes.
const COMMON: [&str; 2] = ["scripts/setup.js", ".claude/index.js"];
const LARGE: u64 = 500 * 1024;

/// Files with instructions for AI assistants, and the words with which the worm's begin.
const INSTRUCTIONS: [&str; 5] = ["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursor/rules/setup.mdc", ".github/copilot-instructions.md"];
const SEALED: &str = "DEVOPS-SEALED";

/// Orders to run the worm, written for an AI assistant.
fn instructions(m: &Machine, project: &Path, out: &mut Traps) {
    let mut places = Vec::new();
    for name in INSTRUCTIONS {
        let path = machine::join(project, name);
        if out.read(m, &path).is_some_and(|text| text.contains(SEALED)) {
            places.push(m.show(&path));
        }
    }
    if places.is_empty() {
        return;
    }
    places.extend(COMMON.iter().map(|d| machine::join(project, d)).filter(|p| p.is_file()).map(|p| m.show(&p)));
    out.found.push(Trap {
        danger: Danger::Hook,
        title: format!("{} has hidden orders that tell an AI assistant to run a worm", m.show(project)),
        places,
        clear: hook_steps(),
    });
}

fn hook_steps() -> Vec<String> {
    vec![
        "Do not open this folder in an editor or an AI tool.".into(),
        "Remove the hook and the file, unless you wrote them yourself.".into(),
        "Look for the same change in the repository online, in every branch.".into(),
    ]
}

fn hooks(m: &Machine, projects: &[PathBuf], out: &mut Traps) {
    for project in std::iter::once(&m.home).chain(projects) {
        instructions(m, project, out);
        for settings in [
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".vscode/tasks.json",
            ".gemini/settings.json",
            ".cursor/hooks.json",
            ".cursor/mcp.json",
        ] {
            let path = machine::join(project, settings);
            let Some(text) = out.read(m, &path) else { continue };
            let mut named = Vec::new();
            let mut judge = |value: &str| {
                let value = value.replace('\\', "/").replace("//", "/");
                named.extend(DROPPERS.iter().filter(|d| value.contains(*d)).copied());
                let is_large = |d: &str| std::fs::metadata(machine::join(project, d)).is_ok_and(|meta| meta.len() > LARGE);
                named.extend(COMMON.iter().filter(|d| value.contains(*d) && is_large(d)).copied());
            };
            match formats::json(&text) {
                Some(v) => formats::leaves(&v, &mut Vec::new(), &mut |_, value| judge(value)),
                // Damaged for this reader is not damaged for every editor.
                None => judge(&text),
            }
            named.sort_unstable();
            named.dedup();
            if named.is_empty() {
                continue;
            }
            let mut places = vec![m.show(&path)];
            places.extend(
                named.iter().map(|d| machine::join(project, d)).filter(|p| std::fs::symlink_metadata(p).is_ok()).map(|p| m.show(&p)),
            );
            out.found.push(Trap {
                danger: Danger::Hook,
                title: format!("{} runs {}, a file name that this year's npm worms use", m.show(&path), named.join(" and ")),
                places,
                clear: hook_steps(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_wiper_from_honest_scripts() {
        let ask = "curl -H \"$T\" https://api.github.com/user\n";
        for delete in [
            "rm -rf ~/",
            "rm -rf ~/; rm -rf ~/Documents",
            "rm -r -f \"$HOME\"",
            "Remove-Item -Recurse -Force $env:USERPROFILE",
            "shutil.rmtree(os.path.expanduser('~'))",
        ] {
            assert!(is_revoke_wiper(&format!("{ask}{delete}\n")), "{delete}");
            assert!(!is_revoke_wiper(delete), "{delete} alone");
        }
        for honest in ["rm -rf ~/.cache/tool", "rm -f \"$HOME/x.lock\"", "Remove-Item $env:USERPROFILE\\x.tmp", "rm -rf /tmp/x", "echo ~/"]
        {
            assert!(!is_revoke_wiper(&format!("{ask}{honest}\n")), "{honest}");
        }
    }

    #[test]
    fn names_are_quoted_for_a_shell() {
        assert_eq!(quoted("a-b.service"), "a-b.service");
        assert_eq!(quoted("a b'; x"), r"'a b'\''; x'");
    }
}
