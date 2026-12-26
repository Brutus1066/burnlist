//! Looking, and keeping progress: what the commands and the full-screen view share.

use crate::case::Case;
use crate::look::{Scope, look};
use crate::plan::Plan;
use crate::walk::Progress;
use std::path::PathBuf;

#[derive(Clone)]
pub struct Session {
    /// Where to look. A plan that was started keeps its own.
    pub scope: Scope,
    /// The file with the progress.
    pub path: PathBuf,
}

impl Session {
    /// `asked` is what the command line says, if it says anything.
    pub fn open(asked: Scope, path: PathBuf) -> Result<Self, String> {
        let scope = match Case::load(&path)? {
            Some(case) if asked == Scope::default() || asked == case.scope => case.scope,
            Some(_) => {
                return Err("a plan was already started, and it keeps looking where it looked then. Leave out --home, --also, --skip and --chats, or end that plan with burnlist forget".into());
            }
            None => asked,
        };
        Ok(Self { scope, path })
    }

    /// Looks now. If a plan was started, says what became of each key in it.
    pub fn plan(&self, progress: &Progress) -> Result<Plan, String> {
        let machine = self.scope.machine()?;
        let seen = look(&machine, &self.scope, progress);
        let Some(mut case) = Case::load(&self.path)? else {
            return Ok(Plan::fresh(seen.scan, seen.traps));
        };
        let (plan, is_changed) = Plan::compare(&mut case, seen.scan, seen.traps, machine.now);
        if is_changed {
            case.save(&self.path)?;
        }
        Ok(plan)
    }

    /// Starts keeping progress on a fresh plan.
    pub fn start(&self, plan: &mut Plan, now: i64) -> Result<(), String> {
        if Case::load(&self.path)?.is_some() {
            return Err("a plan was already started. See it with burnlist check, or end it with burnlist forget".into());
        }
        Case::start(plan, self.scope.clone(), now)?.save(&self.path)?;
        plan.started = Some(now);
        Ok(())
    }

    /// Marks steps as done, or takes that back. All of them, or none if a number is wrong.
    pub fn mark(&self, numbers: &[usize], is_done: bool, now: i64) -> Result<Vec<String>, String> {
        let Some(mut case) = Case::load(&self.path)? else {
            return Err("no plan was started. Start one with burnlist start".into());
        };
        let mut names = Vec::new();
        for n in numbers {
            if !case.mark(*n, is_done, now) {
                return Err(format!("there is no step {n}. The numbers are in burnlist plan"));
            }
            let entry = case.entries.iter().find(|e| e.n == *n).unwrap();
            let name = crate::service::get(&entry.service).name;
            names.push(if entry.label.is_empty() { name.to_string() } else { format!("{name}: {}", entry.label) });
        }
        case.save(&self.path)?;
        Ok(names)
    }
}
