//! Logs of AI coding tools. Keys end up there when a tool read a file or ran a command.

use crate::machine::{self, Machine};
use crate::scan::{Collector, Found};
use crate::token::{self, Hit};
use crate::walk::Progress;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The last part of a log is read, so that a huge one does not fill the memory.
const MOST: u64 = 128 * 1024 * 1024;

pub fn read(c: &mut Collector, progress: &Progress) {
    let paths = logs(c.machine);
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 4);
    let read: Vec<(PathBuf, machine::Read, Vec<Hit>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut mine = Vec::new();
                    while let Some(path) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                        progress.logs.fetch_add(1, Ordering::Relaxed);
                        // Only what was found is kept, not the text.
                        mine.push(match machine::read_end(path, MOST) {
                            machine::Read::Text(text) => (path.clone(), machine::Read::Text(String::new()), token::find_all(&text)),
                            machine::Read::End(text, note) => {
                                (path.clone(), machine::Read::End(String::new(), note), token::find_all(&text))
                            }
                            other => (path.clone(), other, Vec::new()),
                        });
                    }
                    mine
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().expect("a log reader stopped")).collect()
    });
    let mut read = read;
    read.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, outcome, hits) in read {
        if c.take(&path, |_| outcome.clone()).is_some() {
            for hit in hits {
                c.add(&path, Found::new(hit.service, hit.label, hit.secret.expose()).line(hit.line));
            }
        }
    }
}

fn logs(m: &Machine) -> Vec<PathBuf> {
    let claude = m.var_path("CLAUDE_CONFIG_DIR").unwrap_or_else(|| m.at_home(".claude"));
    let codex = m.var_path("CODEX_HOME").unwrap_or_else(|| m.at_home(".codex"));
    let mut open = vec![
        claude.join("projects"),
        claude.join("shell-snapshots"),
        claude.join("file-history"),
        codex.join("sessions"),
        codex.join("archived_sessions"),
        m.at_home(".gemini/tmp"),
        m.data("opencode/storage"),
        m.at_home(".aider.chat.history.md"),
    ];
    let mut out = vec![claude.join("history.jsonl"), codex.join("history.jsonl")];
    while let Some(path) = open.pop() {
        match std::fs::read_dir(&path) {
            Ok(list) => {
                for entry in list.flatten() {
                    match entry.file_type() {
                        Ok(kind) if kind.is_dir() => open.push(entry.path()),
                        Ok(kind) if kind.is_file() => out.push(entry.path()),
                        _ => {}
                    }
                }
            }
            Err(_) => out.push(path),
        }
    }
    out.sort();
    out
}
