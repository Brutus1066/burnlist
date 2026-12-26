//! The numbered list of things to cancel, and what became of each.

use crate::case::{Case, Entry};
use crate::scan::{Guard, Key, Learned, LeftOut, Place, Scan, Trouble};
use crate::service::{self, Service, Step};
use crate::traps::Traps;
use serde::Serialize;

/// What this computer says about a key now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "now", content = "reason")]
pub enum Here {
    /// A step that is not about a key on this computer.
    NotAKey,
    Present,
    /// No copy left where it was, nor anywhere else that was searched.
    Gone,
    /// A file it was in could not be read this time.
    Unknown(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct Item {
    pub n: usize,
    pub service: String,
    pub label: String,
    pub guard: Guard,
    pub places: Vec<Place>,
    pub expires: Option<i64>,
    pub here: Here,
    /// You said that it is cancelled at the service.
    pub is_done: bool,
    /// Appeared after the plan was started.
    pub is_new: bool,
    /// Its place in `Plan::keys`.
    #[serde(skip)]
    pub key: Option<usize>,
}

impl Item {
    pub fn about(&self) -> &'static Service {
        service::get(&self.service)
    }

    pub fn is_key(&self) -> bool {
        !service::is_manual(&self.service)
    }

    /// "GitHub, gh, bob at github.com"
    pub fn title(&self) -> String {
        if self.is_key() { format!("{}: {}", self.about().name, self.label) } else { self.about().name.to_string() }
    }
}

pub struct Plan {
    pub items: Vec<Item>,
    pub keys: Vec<Key>,
    pub traps: Traps,
    pub trouble: Vec<Trouble>,
    pub left_out: LeftOut,
    pub learned: Learned,
    pub files: usize,
    pub folders: usize,
    /// When it was started, if progress is being kept.
    pub started: Option<i64>,
}

impl Plan {
    /// A plan made on the spot, without keeping progress.
    pub fn fresh(scan: Scan, traps: Traps) -> Self {
        let mut items = Vec::new();
        for step in Step::ALL {
            // Steps for everyone come first in their part.
            for s in service::CATALOG.iter().filter(|s| s.step == step && service::is_manual(s.id)) {
                items.push(manual(s));
            }
            items.extend(scan.keys.iter().enumerate().filter(|(_, k)| service::get(k.service).step == step).map(|(at, k)| item(k, at)));
        }
        for (i, item) in items.iter_mut().enumerate() {
            item.n = i + 1;
        }
        Self::with(items, scan, traps, None)
    }

    fn with(items: Vec<Item>, scan: Scan, traps: Traps, started: Option<i64>) -> Self {
        Self {
            items,
            keys: scan.keys,
            traps,
            trouble: scan.trouble,
            left_out: scan.left_out,
            learned: scan.learned,
            files: scan.files,
            folders: scan.folders,
            started,
        }
    }

    /// What became of the keys in a case. Keys that were not in it are added to it.
    /// Returns whether the case changed.
    pub fn compare(case: &mut Case, scan: Scan, traps: Traps, now: i64) -> (Self, bool) {
        let prints = case.prints(&scan.keys);
        let mut is_matched = vec![false; scan.keys.len()];
        let mut items = Vec::new();
        for entry in &case.entries {
            let mut i = from_entry(entry, case.started);
            if i.is_key() {
                // One password at two servers is two entries with one fingerprint: the name decides.
                let same: Vec<usize> = (0..scan.keys.len()).filter(|i| entry.is_same(&scan.keys[*i], prints[*i].as_deref())).collect();
                let by_name = same.iter().find(|i| scan.keys[**i].label == entry.label);
                let others = || {
                    same.iter()
                        .find(|i| !is_matched[**i] && !case.entries.iter().any(|e| e.n != entry.n && e.label == scan.keys[**i].label))
                };
                let at = by_name.or_else(others).copied();
                match at {
                    Some(at) => {
                        is_matched[at] = true;
                        let key = &scan.keys[at];
                        i.here = Here::Present;
                        i.key = Some(at);
                        (i.places, i.guard, i.expires) = (key.places.clone(), key.guard, key.expires);
                    }
                    // Another terminal, or a service, can still have it.
                    None if entry.places.iter().any(|p| p.path.starts_with("variable ")) => {
                        i.here = Here::Unknown("It was in a variable, which is not set in this terminal but may be elsewhere.".into());
                    }
                    None => {
                        let closed =
                            scan.trouble.iter().find(|t| entry.places.iter().any(|p| p.path == t.path || is_below(&p.path, &t.path)));
                        i.here = closed.map_or(Here::Gone, |t| Here::Unknown(format!("{}: {}", t.path, t.reason)));
                    }
                }
            }
            items.push(i);
        }
        let mut is_changed = false;
        for ((key, print), _) in scan.keys.iter().zip(prints).zip(&is_matched).filter(|(_, is_matched)| !**is_matched) {
            let started = case.started;
            items.push(from_entry(case.add(key, print, now), started));
            is_changed = true;
        }
        items.sort_by_key(|i| (i.about().step, i.is_key(), service::rank(&i.service), i.n));
        (Self::with(items, scan, traps, Some(case.started)), is_changed)
    }

    pub fn key_items(&self) -> impl Iterator<Item = &Item> {
        self.items.iter().filter(|i| i.is_key())
    }

    pub fn left(&self) -> usize {
        self.items.iter().filter(|i| !i.is_done).count()
    }

    pub fn is_finished(&self) -> bool {
        self.left() == 0
    }
}

/// The items of one service, side by side in the plan.
pub struct Group<'a> {
    pub service: &'static Service,
    pub items: Vec<&'a Item>,
}

/// The plan in its parts, each with its services.
pub fn parts(plan: &Plan) -> Vec<(Step, Vec<Group<'_>>)> {
    let mut out: Vec<(Step, Vec<Group>)> = Vec::new();
    for item in &plan.items {
        let service = item.about();
        if out.last().is_none_or(|(step, _)| *step != service.step) {
            out.push((service.step, Vec::new()));
        }
        let groups = &mut out.last_mut().unwrap().1;
        match groups.last_mut() {
            Some(g) if g.service.id == service.id => g.items.push(item),
            _ => groups.push(Group { service, items: vec![item] }),
        }
    }
    out
}

/// `~/work/x/.env` lies below `~/work`.
fn is_below(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder).is_some_and(|rest| rest.starts_with(['/', '\\']))
}

fn manual(s: &Service) -> Item {
    Item {
        n: 0,
        service: s.id.into(),
        label: String::new(),
        guard: Guard::Plain,
        places: vec![],
        expires: None,
        here: Here::NotAKey,
        is_done: false,
        is_new: false,
        key: None,
    }
}

fn item(k: &Key, at: usize) -> Item {
    Item {
        n: 0,
        service: k.service.into(),
        label: k.label.clone(),
        guard: k.guard,
        places: k.places.clone(),
        expires: k.expires,
        here: Here::Present,
        is_done: false,
        is_new: false,
        key: Some(at),
    }
}

fn from_entry(e: &Entry, started: i64) -> Item {
    Item {
        n: e.n,
        service: e.service.clone(),
        label: e.label.clone(),
        guard: e.guard,
        places: e.places.clone(),
        expires: e.expires,
        here: if service::is_manual(&e.service) { Here::NotAKey } else { Here::Present },
        is_done: e.done.is_some(),
        is_new: e.added > started,
        key: None,
    }
}
