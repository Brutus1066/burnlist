//! Collects what is found, and joins the copies of one key into one entry.

use crate::machine::{self, Machine, Read, clean};
use crate::secret::Secret;
use crate::service;
use crate::token;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// How easily a program that runs as you gets at a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Guard {
    /// Readable text.
    Plain,
    /// In the system's keychain, which hands it to programs that run as you.
    Keychain,
    /// Needs a passphrase that is not on the disk.
    Passphrase,
}

impl Guard {
    pub fn text(self) -> &'static str {
        match self {
            Guard::Plain => "plain text",
            Guard::Keychain => "in the keychain",
            Guard::Passphrase => "has a passphrase",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Place {
    /// The file, or a name such as `variable GH_TOKEN`.
    pub path: String,
    pub line: Option<u32>,
}

/// One key, wherever it lies.
#[derive(Clone, Debug)]
pub struct Key {
    pub service: &'static str,
    pub label: String,
    /// `None` when it cannot be read here, for example because the keychain holds it.
    pub secret: Option<Secret>,
    pub guard: Guard,
    pub places: Vec<Place>,
    /// When it stops working by itself, in seconds since 1970.
    pub expires: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Trouble {
    pub path: String,
    pub reason: String,
}

/// Things that were seen and left out of the list, so that nobody has to guess.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LeftOut {
    /// `changeme`, `${TOKEN}` and the like.
    pub placeholders: usize,
    /// Passwords of servers on this computer.
    pub local: usize,
    pub expired: usize,
    /// SSH keys whose secret half is in a security key.
    pub hardware: usize,
}

/// What a thief learns besides keys.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Learned {
    pub emails: BTreeSet<String>,
    pub servers: BTreeSet<String>,
    pub browsers: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub keys: Vec<Key>,
    pub trouble: Vec<Trouble>,
    pub left_out: LeftOut,
    pub learned: Learned,
    /// Files opened, and folders gone through.
    pub files: usize,
    pub folders: usize,
}

/// Something a file reader found.
pub struct Found {
    pub service: &'static str,
    pub label: String,
    pub secret: Option<Secret>,
    pub guard: Guard,
    pub line: Option<u32>,
    pub expires: Option<i64>,
    /// Other secrets of the same login, such as a short-lived token next to a lasting one.
    pub with: Vec<Secret>,
}

impl Found {
    pub fn new(service: &'static str, label: impl Into<String>, value: &str) -> Self {
        Self {
            service,
            label: label.into(),
            secret: Some(Secret::new(value.trim())),
            guard: Guard::Plain,
            line: None,
            expires: None,
            with: Vec::new(),
        }
    }

    /// The key is known to exist, but its value is not in a readable file.
    pub fn unseen(service: &'static str, label: impl Into<String>, guard: Guard) -> Self {
        Self { service, label: label.into(), secret: None, guard, line: None, expires: None, with: Vec::new() }
    }

    pub fn line(self, line: u32) -> Self {
        Self { line: Some(line), ..self }
    }

    pub fn with(mut self, value: Option<&str>) -> Self {
        self.with.extend(value.map(Secret::new));
        self
    }

    pub fn guard(self, guard: Guard) -> Self {
        Self { guard, ..self }
    }

    pub fn expires(self, expires: Option<i64>) -> Self {
        Self { expires, ..self }
    }
}

pub struct Collector<'a> {
    pub machine: &'a Machine,
    keys: Vec<Key>,
    by_value: HashMap<Secret, Vec<usize>>,
    /// Files that were read, so that none is read or counted twice.
    seen: HashSet<PathBuf>,
    /// Files of which only the end was read, so that line numbers would be wrong.
    parts: HashSet<PathBuf>,
    pub trouble: BTreeSet<Trouble>,
    pub left_out: LeftOut,
    pub learned: Learned,
    pub files: usize,
    pub folders: usize,
}

impl<'a> Collector<'a> {
    pub fn new(machine: &'a Machine) -> Self {
        Self {
            machine,
            keys: Vec::new(),
            by_value: HashMap::new(),
            seen: HashSet::new(),
            parts: HashSet::new(),
            trouble: BTreeSet::new(),
            left_out: LeftOut::default(),
            learned: Learned::default(),
            files: 0,
            folders: 0,
        }
    }

    /// The text of a file, once. Anything that kept it from being read is noted.
    pub fn read(&mut self, path: &Path) -> Option<String> {
        self.take(path, machine::read)
    }

    pub fn take(&mut self, path: &Path, read: impl Fn(&Path) -> Read) -> Option<String> {
        // The same file under two names, such as a link into a dotfiles folder, is one place.
        let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.seen.contains(&real) {
            return None;
        }
        match read(path) {
            Read::Missing => None,
            Read::Text(text) => {
                self.seen.insert(real);
                self.files += 1;
                Some(text)
            }
            Read::End(text, note) => {
                self.seen.insert(real);
                self.files += 1;
                self.parts.insert(path.to_path_buf());
                self.note(path, &note);
                Some(text)
            }
            Read::Skipped(reason) => {
                self.seen.insert(real);
                self.note(path, &reason);
                None
            }
        }
    }

    pub fn note(&mut self, path: &Path, reason: &str) {
        self.trouble.insert(Trouble { path: self.machine.show(path), reason: reason.to_string() });
    }

    pub fn add(&mut self, path: &Path, mut found: Found) {
        if self.parts.contains(path) {
            found.line = None;
        }
        let shown = self.machine.show(path);
        self.add_at(shown, found);
    }

    pub fn add_at(&mut self, place: String, found: Found) {
        if found.expires.is_some_and(|at| at <= self.machine.now) {
            self.left_out.expired += 1;
            return;
        }
        let place = Place { path: place, line: found.line };
        let label = safe_label(&found.label, found.secret.as_ref());
        let old = match &found.secret {
            Some(secret) => self.by_value.get(secret).and_then(|same| {
                same.iter().copied().find(|i| {
                    let key = &self.keys[*i];
                    // One password at two servers has to be changed twice.
                    match (login(key.service, &key.label), login(found.service, &label)) {
                        (Some(a), Some(b)) => a == b,
                        _ => true,
                    }
                })
            }),
            None => self
                .keys
                .iter()
                .position(|k| k.secret.is_none() && k.service == found.service && k.label == label && k.guard == found.guard),
        };
        if let Some(i) = old {
            let key = &mut self.keys[i];
            // `project` and `other` are guesses from a name: a surer one wins.
            if is_vague(key.service) && !is_vague(found.service) {
                (key.service, key.label) = (found.service, label);
            } else if key.label.is_empty() || login(key.service, &key.label).is_none() && login(found.service, &label).is_some() {
                key.label = label;
            }
            key.guard = key.guard.min(found.guard);
            key.expires = key.expires.max(found.expires);
            // A second line of the same file adds nothing.
            if !key.places.iter().any(|p| p.path == place.path) {
                key.places.push(place);
            }
            return;
        }
        if let Some(secret) = &found.secret {
            self.by_value.entry(secret.clone()).or_default().push(self.keys.len());
        }
        self.keys.push(Key {
            service: found.service,
            label,
            secret: found.secret,
            guard: found.guard,
            places: vec![place],
            expires: found.expires,
        });
    }

    /// Adds keys that can be told by their shape, except those in `known`.
    pub fn add_by_shape(&mut self, path: &Path, text: &str, known: &[Secret]) {
        for hit in token::find_all(text) {
            if !known.contains(&hit.secret) {
                self.add(path, Found::new(hit.service, hit.label, hit.secret.expose()).line(hit.line));
            }
        }
    }

    pub fn finish(self) -> Scan {
        let mut keys = self.keys;
        for key in &mut keys {
            key.places.sort();
        }
        keys.sort_by(|a, b| {
            let order = |k: &Key| (service::rank(k.service), k.guard);
            order(a).cmp(&order(b)).then_with(|| a.label.cmp(&b.label)).then_with(|| a.places.cmp(&b.places))
        });
        Scan {
            keys,
            trouble: self.trouble.into_iter().collect(),
            left_out: self.left_out,
            learned: self.learned,
            files: self.files,
            folders: self.folders,
        }
    }
}

/// `bob at host`, for the kinds of login where people use one password in several places.
fn login<'a>(service: &str, label: &'a str) -> Option<&'a str> {
    if !matches!(service, "database" | "ftp" | "other" | "git" | "packages" | "docker") || !label.contains(" at ") {
        return None;
    }
    // Behind the name of a variable: `DATABASE_URL: bob at host`
    Some(label.rsplit(": ").next().unwrap_or(label))
}

fn is_vague(service: &str) -> bool {
    matches!(service, "project" | "other" | "key-file" | "git" | "packages")
}

/// Labels come from files: names of profiles, hosts, variables. Someone may have pasted a key
/// where a name belongs, so a label never shows anything that looks like one.
fn safe_label(label: &str, secret: Option<&Secret>) -> String {
    let mut label = clean(label.trim());
    if let Some(secret) = secret.filter(|s| s.expose().len() >= 4 && label.contains(s.expose())) {
        label = label.replace(secret.expose(), "(hidden)");
    }
    for hit in token::find_all(&label) {
        label = label.replace(hit.secret.expose(), "(hidden)");
    }
    if label.chars().count() > 100 {
        label = label.chars().take(99).chain(['…']).collect();
    }
    label
}

/// How many keys there are of each kind of guard.
pub fn guards(keys: &[Key]) -> BTreeMap<Guard, usize> {
    let mut out = BTreeMap::new();
    for key in keys {
        *out.entry(key.guard).or_default() += 1;
    }
    out
}
