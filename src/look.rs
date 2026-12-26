//! One full look at a computer.

use crate::machine::Machine;
use crate::scan::{Collector, Scan, Trouble};
use crate::traps::{self, Traps};
use crate::walk::{self, Progress};
use crate::{chats, known};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Where to look.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// Another home folder than your own.
    pub home: Option<PathBuf>,
    pub also: Vec<PathBuf>,
    /// Folders to leave out.
    pub skip: Vec<PathBuf>,
    pub chats: bool,
}

impl Scope {
    pub fn machine(&self) -> Result<Machine, String> {
        match &self.home {
            None => Machine::here(),
            Some(home) if home.is_dir() => Ok(Machine::at(home.clone())),
            Some(home) => Err(format!("{} is not a folder that can be opened", home.display())),
        }
    }
}

pub struct Look {
    pub scan: Scan,
    pub traps: Traps,
}

pub fn look(machine: &Machine, scope: &Scope, progress: &Progress) -> Look {
    let mut c = Collector::new(machine);
    known::all(&mut c);
    let picked = walk::pick(&machine.home, &walk::roots(machine, &scope.also), &scope.skip, progress);
    walk::read(&mut c, &picked);
    if scope.chats {
        chats::read(&mut c, progress);
    }
    let traps = traps::look(machine, &picked.projects);
    c.trouble.extend(traps.trouble.iter().cloned());
    Look { scan: c.finish(), traps }
}

/// Only the traps, which is quicker.
pub fn traps_only(machine: &Machine, scope: &Scope) -> Traps {
    let picked = walk::pick(&machine.home, &walk::roots(machine, &scope.also), &scope.skip, &Progress::default());
    let mut out = traps::look(machine, &picked.projects);
    // A hook could be in a folder that did not open.
    out.trouble.extend(picked.closed.iter().map(|(path, reason)| Trouble { path: machine.show(path), reason: reason.clone() }));
    out
}
