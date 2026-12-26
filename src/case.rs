//! The saved plan: which keys there were, and which you cancelled. It never holds a key, only
//! a salted Argon2id fingerprint, made the way passwords are stored, to know the key again.

use crate::look::Scope;
use crate::machine::Machine;
use crate::plan::Plan;
use crate::scan::{Guard, Key, Place};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const FORMAT: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub format: u32,
    pub started: i64,
    salt: String,
    pub scope: Scope,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub n: usize,
    pub service: String,
    pub label: String,
    print: Option<String>,
    pub guard: Guard,
    pub places: Vec<Place>,
    pub expires: Option<i64>,
    pub added: i64,
    /// When you said it was cancelled.
    pub done: Option<i64>,
}

impl Entry {
    pub fn is_same(&self, key: &Key, print: Option<&str>) -> bool {
        match (&self.print, print) {
            (Some(mine), Some(other)) => mine == other,
            (None, None) => self.service == key.service && self.label == key.label && self.guard == key.guard,
            _ => false,
        }
    }
}

impl Case {
    /// Numbers are the ones of the plan, and never change afterwards.
    pub fn start(plan: &Plan, scope: Scope, now: i64) -> Result<Self, String> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("no random numbers from the system: {e}"))?;
        let mut case = Self { format: FORMAT, started: now, salt: STANDARD_NO_PAD.encode(salt), scope, entries: Vec::new() };
        let prints = case.prints(&plan.keys);
        let entry = |item: &crate::plan::Item| Entry {
            n: item.n,
            service: item.service.clone(),
            label: item.label.clone(),
            print: item.key.and_then(|at| prints[at].clone()),
            guard: item.guard,
            places: item.places.clone(),
            expires: item.expires,
            added: now,
            done: None,
        };
        case.entries = plan.items.iter().map(entry).collect();
        Ok(case)
    }

    pub fn add(&mut self, key: &Key, print: Option<String>, now: i64) -> &Entry {
        let n = self.entries.iter().map(|e| e.n).max().unwrap_or(0) + 1;
        self.entries.push(Entry {
            n,
            service: key.service.into(),
            label: key.label.clone(),
            print,
            guard: key.guard,
            places: key.places.clone(),
            expires: key.expires,
            // Also when the clock went back.
            added: now.max(self.started + 1),
            done: None,
        });
        self.entries.last().unwrap()
    }

    /// The fingerprints of these keys, each about 20 ms of work, on several cores.
    pub fn prints(&self, keys: &[Key]) -> Vec<Option<String>> {
        let salt = self.salt.as_bytes();
        let next = AtomicUsize::new(0);
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 6);
        let mut out: Vec<(usize, Option<String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut mine = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(key) = keys.get(i) else { return mine };
                            mine.push((i, key.secret.as_ref().map(|s| fingerprint(s.expose(), salt))));
                        }
                    })
                })
                .collect();
            handles.into_iter().flat_map(|h| h.join().expect("a fingerprint thread stopped")).collect()
        });
        out.sort_by_key(|(i, _)| *i);
        out.into_iter().map(|(_, p)| p).collect()
    }

    /// `%LOCALAPPDATA%\burnlist` or `~/.local/state/burnlist`, or what BURNLIST_DATA says.
    pub fn path() -> Result<PathBuf, String> {
        let m = Machine::here()?;
        let folder = if let Some(own) = m.var_path("BURNLIST_DATA") {
            own
        } else if cfg!(windows) {
            m.local("burnlist")
        } else {
            m.var_path("XDG_STATE_HOME").unwrap_or_else(|| m.at_home(".local/state")).join("burnlist")
        };
        Ok(folder.join("plan.json"))
    }

    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("could not read {}: {e}", path.display())),
        };
        let damaged = |e: &dyn std::fmt::Display| format!("{} is damaged ({e}). Move it away to start again", path.display());
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| damaged(&e))?;
        match value.get("format").and_then(serde_json::Value::as_u64) {
            Some(f) if f == u64::from(FORMAT) => serde_json::from_value(value).map(Some).map_err(|e| damaged(&e)),
            Some(f) if f > u64::from(FORMAT) => Err(format!("{} was made by a newer burnlist. Update this one", path.display())),
            _ => Err(damaged(&"no format number")),
        }
    }

    /// Marks a step as cancelled at its service, or takes that back. False for an unknown number.
    pub fn mark(&mut self, n: usize, is_done: bool, now: i64) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|e| e.n == n) else { return false };
        entry.done = is_done.then(|| entry.done.unwrap_or(now));
        true
    }

    /// Writes a new file and then puts it in place, so that a crash leaves the old one whole.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_private(path, text.as_bytes()).map_err(|e| format!("could not save {}: {e}", path.display()))
    }
}

fn fingerprint(value: &str, salt: &[u8]) -> String {
    // The second choice that OWASP recommends for passwords: 19 MiB, two passes.
    let params = Params::new(19 * 1024, 2, 1, Some(16)).expect("these settings are valid");
    let mut out = [0u8; 16];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(value.as_bytes(), salt, &mut out)
        .expect("the salt is long enough");
    STANDARD_NO_PAD.encode(out)
}

/// Replaces a file in one step, readable by you only.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(folder)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temp = folder.join(format!(".{name}.{}.new", std::process::id()));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}
