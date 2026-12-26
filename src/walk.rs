//! Goes through project folders and picks the files that usually hold keys.

use crate::known;
use crate::machine::{self, Machine};
use crate::names;
use crate::scan::Collector;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

/// Folders with nothing of your own in them: installed packages, caches, build output, and
/// what the system itself keeps.
const SKIP: &[&str] = &[
    "node_modules",
    "bower_components",
    "vendor",
    "target",
    "site-packages",
    "dist-packages",
    "__pycache__",
    "venv",
    ".venv",
    ".tox",
    ".nox",
    ".cache",
    ".cargo",
    ".rustup",
    ".npm",
    ".nuget",
    ".m2",
    ".gradle",
    ".pnpm-store",
    ".yarn",
    ".terraform",
    ".next",
    ".nuxt",
    ".svn",
    ".hg",
    "$recycle.bin",
    "system volume information",
    ".trash",
    ".trashes",
    "lost+found",
];

/// Folders of the system, at the top of a disk only: `~/dev` is where people work.
const SYSTEM: &[&str] = &["windows", "program files", "program files (x86)", "programdata", "proc", "sys", "dev"];

/// Whether a folder is left out because of its name and where it is.
fn is_skipped(folder: &Path, low: &str, path: &Path) -> bool {
    SKIP.contains(&low)
        || SYSTEM.contains(&low) && folder.parent().is_none()
        // What programs keep is read by `known`. Someone's project can have these names too.
        || low == "appdata" && path.join("Roaming").is_dir()
        || low == "library" && path.join("Preferences").is_dir()
}

#[derive(Default)]
pub struct Picked {
    pub files: Vec<PathBuf>,
    pub folders: usize,
    /// Folders that could not be opened, and why.
    pub closed: Vec<(PathBuf, String)>,
    /// Folders with settings of an editor or an AI tool, which can start programs, or with
    /// instructions for an AI tool.
    pub projects: Vec<PathBuf>,
}

/// How far a search is, for a screen that shows it.
#[derive(Default)]
pub struct Progress {
    pub folders: AtomicUsize,
    /// Logs of AI tools.
    pub logs: AtomicUsize,
}

impl Progress {
    pub fn text(&self) -> String {
        let logs = match self.logs.load(Ordering::Relaxed) {
            0 => String::new(),
            n => format!(" and {n} chat logs"),
        };
        format!("Looking through your folders: {}{logs} so far", self.folders.load(Ordering::Relaxed))
    }
}

struct Queue {
    waiting: Vec<(PathBuf, bool)>,
    /// Folders waiting or being read. At 0 the work is done.
    open: usize,
}

/// Looks through these folders. In the home folder itself, folders that start with a dot
/// belong to programs and are read by `known`.
pub fn pick(home: &Path, roots: &[PathBuf], skip: &[PathBuf], progress: &Progress) -> Picked {
    let start: Vec<(PathBuf, bool)> = roots.iter().map(|r| (r.clone(), r == home)).collect();
    let queue = Mutex::new(Queue { open: start.len(), waiting: start });
    let is_more = Condvar::new();
    let total = Mutex::new(Picked::default());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(2, 8);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut mine = Picked::default();
                loop {
                    let (folder, is_home) = {
                        let mut q = queue.lock().unwrap();
                        loop {
                            if let Some(next) = q.waiting.pop() {
                                break next;
                            }
                            if q.open == 0 {
                                drop(q);
                                let mut all = total.lock().unwrap();
                                all.files.append(&mut mine.files);
                                all.closed.append(&mut mine.closed);
                                all.projects.append(&mut mine.projects);
                                all.folders += mine.folders;
                                return;
                            }
                            q = is_more.wait(q).unwrap();
                        }
                    };
                    let mut below = look(&folder, is_home, &mut mine);
                    // A folder that was asked for by name is gone through once, as such.
                    below.retain(|p| !roots.contains(p) && !skip.iter().any(|s| is_same(p, s)));
                    progress.folders.fetch_add(1, Ordering::Relaxed);
                    let mut q = queue.lock().unwrap();
                    q.open += below.len();
                    q.open -= 1;
                    q.waiting.extend(below.into_iter().map(|p| (p, false)));
                    drop(q);
                    is_more.notify_all();
                }
            });
        }
    });
    let mut all = total.into_inner().unwrap();
    all.files.sort();
    all.files.dedup();
    all.closed.sort();
    all.projects.sort();
    all.projects.dedup();
    all
}

/// Windows and macOS do not tell upper and lower case apart, and the name on the command line
/// can be written in any way.
fn is_same(path: &Path, asked: &Path) -> bool {
    path == asked
        || path.file_name().zip(asked.file_name()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            && std::fs::canonicalize(path).ok().zip(std::fs::canonicalize(asked).ok()).is_some_and(|(a, b)| a == b)
}

/// One folder: keeps its interesting files, and returns the folders below it.
fn look(folder: &Path, is_home: bool, mine: &mut Picked) -> Vec<PathBuf> {
    let list = match std::fs::read_dir(folder) {
        Ok(list) => list,
        Err(e) => {
            mine.closed.push((folder.to_path_buf(), machine::reason(&e)));
            return Vec::new();
        }
    };
    mine.folders += 1;
    let mut below = Vec::new();
    for entry in list.flatten() {
        // Folders behind links are not followed: a link can lead round in a circle.
        let Ok(kind) = entry.file_type() else { continue };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            let low = name.to_ascii_lowercase();
            if matches!(low.as_str(), ".claude" | ".vscode" | ".gemini" | ".cursor") && !is_home {
                mine.projects.push(folder.to_path_buf());
            }
            if low == ".git" {
                mine.files.push(entry.path().join("config"));
            } else if !is_skipped(folder, &low, &entry.path()) && !(is_home && name.starts_with('.')) {
                below.push(entry.path());
            }
            continue;
        }
        match name.as_ref() {
            "CLAUDE.md" | "AGENTS.md" | "GEMINI.md" => mine.projects.push(folder.to_path_buf()),
            "copilot-instructions.md" => mine.projects.extend(folder.parent().map(Path::to_path_buf)),
            _ => {}
        }
        if sort_of(&entry.path()).is_some() && (kind.is_file() || kind.is_symlink() && entry.path().is_file()) {
            mine.files.push(entry.path());
        }
    }
    below
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sort {
    Assignments,
    Npm,
    Yarn,
    PyPi,
    Composer,
    NuGet,
    Git,
    Kube,
    Google,
    Settings,
    Yaml,
    KeyFile,
    /// Only keys with a known shape.
    Shape,
}

/// What a file is, by its name.
fn sort_of(path: &Path) -> Option<Sort> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let folder = path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    // `.env.example` is there to be read by everybody.
    if ["example", "sample", "template", "dist", "defaults", "schema"].iter().any(|w| name.split(['.', '-', '_']).any(|part| part == *w)) {
        return None;
    }
    let sort = match name.as_str() {
        ".npmrc" => Sort::Npm,
        ".yarnrc.yml" => Sort::Yarn,
        ".pypirc" => Sort::PyPi,
        "auth.json" => Sort::Composer,
        "nuget.config" => Sort::NuGet,
        "config" if folder == ".git" => Sort::Git,
        "kubeconfig" | "kubeconfig.yaml" | "kubeconfig.yml" => Sort::Kube,
        ".mcp.json" | "mcp.json" | "local.settings.json" | "secrets.json" | "secrets.toml" | "secrets.yml" | "secrets.yaml" => {
            Sort::Settings
        }
        "settings.json" | "settings.local.json" if matches!(folder.as_str(), ".claude" | ".vscode" | ".gemini") => Sort::Settings,
        "master.key" | ".vault_pass" | "terraform.tfstate" | "terraform.tfstate.backup" | "wp-config.php" => Sort::Shape,
        ".env" | ".envrc" | ".dev.vars" | ".flaskenv" => Sort::Assignments,
        _ if name.starts_with(".env.") || extension == "env" || extension == "tfvars" => Sort::Assignments,
        _ if name.starts_with("appsettings") && extension == "json" => Sort::Settings,
        _ if (name.starts_with("docker-compose") || name.starts_with("compose")) && matches!(extension, "yml" | "yaml") => Sort::Yaml,
        _ if matches!(extension, "pem" | "key" | "ppk") || matches!(name.as_str(), "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa") => {
            Sort::KeyFile
        }
        _ if extension == "json"
            && (name.contains("service") && name.contains("account")
                || name.contains("credentials")
                || name.starts_with("client_secret")) =>
        {
            Sort::Google
        }
        _ => return None,
    };
    Some(sort)
}

pub fn read(c: &mut Collector, picked: &Picked) {
    c.folders += picked.folders;
    for (path, reason) in &picked.closed {
        c.note(path, reason);
    }
    for path in &picked.files {
        let Some(sort) = sort_of(path) else { continue };
        match sort {
            Sort::Npm => known::npmrc(c, path),
            Sort::Yarn => known::yarnrc(c, path),
            Sort::PyPi => known::pypirc(c, path),
            Sort::Composer => known::composer_auth(c, path),
            Sort::NuGet => known::nuget(c, path),
            Sort::Git => known::git_config(c, path),
            Sort::Kube => known::kubeconfig(c, path),
            Sort::Google => known::google_json(c, path, "saved Google login"),
            Sort::Settings => known::settings_file(c, path),
            // Keynote presentations end in .key too, and no key is this long.
            Sort::KeyFile if std::fs::metadata(path).is_ok_and(|m| m.len() > 64 * 1024) => {}
            Sort::KeyFile => known::key_file(c, path, false),
            Sort::Assignments | Sort::Yaml | Sort::Shape => {
                let Some(text) = c.read(path) else { continue };
                match sort {
                    Sort::Assignments => names::assignments(c, path, &text),
                    Sort::Yaml => known::loose_yaml(c, path, &text),
                    _ => shape(c, path, &text),
                }
            }
        }
    }
}

fn shape(c: &mut Collector, path: &Path, text: &str) {
    use crate::scan::Found;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
    let mut known = Vec::new();
    if name == "wp-config.php" {
        // define( 'DB_PASSWORD', '...' );
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if !line.starts_with("define") {
                continue;
            }
            let quoted: Vec<&str> = line.split(['\'', '"']).collect();
            if let [_, key, _, value, ..] = quoted.as_slice()
                && (*key == "DB_PASSWORD" || *key == "AUTH_KEY" || *key == "SECURE_AUTH_KEY")
                && !crate::token::is_placeholder(value)
                && *value != "put your unique phrase here"
            {
                let service = if *key == "DB_PASSWORD" { "database" } else { "project" };
                let found = Found::new(service, format!("WordPress {key}"), value).line(n as u32 + 1);
                known.extend(found.secret.clone());
                c.add(path, found);
            }
        }
    } else if name == "master.key" || name == ".vault_pass" {
        let value = text.trim();
        if value.len() >= 8 && !value.contains(char::is_whitespace) {
            let label = if name == "master.key" { "Rails master key" } else { "Ansible Vault password" };
            c.add(path, Found::new("project", label, value).line(1));
        }
    }
    c.add_by_shape(path, text, &known);
}

/// The folders to search: the home folder and the ones asked for, each once.
pub fn roots(machine: &Machine, also: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![machine.home.clone()];
    for path in also {
        if !out.contains(path) {
            out.push(path.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_files_by_name() {
        let of = |p: &str| sort_of(Path::new(p));
        assert_eq!(of("a/.env"), Some(Sort::Assignments));
        assert_eq!(of("a/.env.production"), Some(Sort::Assignments));
        assert_eq!(of("a/prod.env"), Some(Sort::Assignments));
        for name in ["a/.env.example", "a/.env.sample", "a/config", "a/settings.json", "a/readme.md", "a/environment.ts"] {
            assert_eq!(of(name), None, "{name}");
        }
        assert_eq!(of(".git/config"), Some(Sort::Git));
        assert_eq!(of("a/my-service-account.json"), Some(Sort::Google));
    }

    #[test]
    fn finds_every_folder_once_and_skips_installed_packages() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        for i in 0..40 {
            let project = home.join(format!("work/p{i}/api"));
            std::fs::create_dir_all(&project).unwrap();
            std::fs::write(project.join(".env"), "").unwrap();
        }
        for skipped in ["work/p1/node_modules/x", ".hidden"] {
            std::fs::create_dir_all(home.join(skipped)).unwrap();
            std::fs::write(home.join(skipped).join(".env"), "").unwrap();
        }
        let picked = pick(home, &[home.to_path_buf()], &[], &Progress::default());
        assert_eq!(picked.files.len(), 40);
        assert_eq!(picked.folders, 82);
        let picked = pick(home, &[home.to_path_buf()], &[home.join("work").join("p3")], &Progress::default());
        assert_eq!(picked.files.len(), 39);
    }

    #[test]
    fn a_folder_inside_another_is_searched_once() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        std::fs::create_dir_all(home.join("x/y")).unwrap();
        let machine = Machine::at(home.to_path_buf());
        let roots = roots(&machine, &[home.join("x"), home.join("x"), home.to_path_buf()]);
        assert_eq!(roots, [home.to_path_buf(), home.join("x")]);
        assert_eq!(pick(home, &roots, &[], &Progress::default()).folders, 3);
    }
}
