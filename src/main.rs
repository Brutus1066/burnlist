use anstream::eprintln;
use burnlist::case::Case;
use burnlist::look::{Scope, traps_only};
use burnlist::plan::{Here, Item, Plan};
use burnlist::session::Session;
use burnlist::traps::Traps;
use burnlist::view::{self, Line};
use burnlist::walk::Progress;
use burnlist::{app, machine, page};
use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A bad package ran on your computer. Which keys did it get, and which do you cancel first?
///
/// Finds the keys that a program running as you could read, looks for traps that delete your
/// files when a stolen key is cancelled, and gives you the steps in a safe order. It never
/// shows a key, changes nothing it finds, and has no code that uses the network.
#[derive(Parser)]
#[command(name = "burnlist", version, after_help = CODES)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    scope: ScopeArgs,
    /// Plain letters instead of ticks and lines
    #[arg(long, global = true)]
    ascii: bool,
}

const CODES: &str = "Exit codes: 0 nothing found, 1 keys to cancel, 2 something could not be looked at (or it could
not run) and nothing was found, 3 a trap was found.
Progress is kept in %LOCALAPPDATA%\\burnlist (or ~/.local/state/burnlist); BURNLIST_DATA changes that.";

#[derive(Args, Clone, Default)]
struct ScopeArgs {
    /// Look at another home folder, such as one on a mounted disk
    #[arg(long, value_name = "FOLDER", global = true)]
    home: Option<PathBuf>,
    /// Search this folder for projects too (can be given several times)
    #[arg(long, value_name = "FOLDER", global = true)]
    also: Vec<PathBuf>,
    /// Leave this folder out, for example one with test files (can be given several times)
    #[arg(long, value_name = "FOLDER", global = true)]
    skip: Vec<PathBuf>,
    /// Search the logs of AI coding tools too, which takes longer
    #[arg(long, global = true)]
    chats: bool,
}

#[derive(Subcommand)]
enum Command {
    /// The full-screen view (also shown when run in a terminal with no command)
    Tui,
    /// What a bad program running as you could take now
    Scan {
        #[arg(long)]
        json: bool,
    },
    /// What to do, in order
    Plan {
        #[arg(long, conflicts_with = "html")]
        json: bool,
        /// Save it as a web page, to print or to open on another computer
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,
    },
    /// Traps that delete your files when a stolen key is cancelled, and other leftovers of worms
    Traps {
        #[arg(long)]
        json: bool,
    },
    /// Start keeping progress. Saves names and places of the keys, never a key
    Start,
    /// What is left to do: looks again and compares with the start
    Check {
        #[arg(long)]
        json: bool,
    },
    /// You cancelled these keys at their service: mark the steps as done
    Done {
        /// The numbers from the plan
        #[arg(required = true, value_name = "NUMBER")]
        numbers: Vec<usize>,
        /// Take it back
        #[arg(long)]
        undo: bool,
    },
    /// Delete the saved progress
    Forget {
        /// Do not ask first
        #[arg(long)]
        yes: bool,
    },
}

const NOTHING: u8 = 0;
const KEYS: u8 = 1;
const FAILED: u8 = 2;
const TRAP: u8 = 3;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let has_screen = std::io::stdout().is_terminal();
    view::use_rich_signs(has_screen && !cli.ascii && shows_rich_signs());
    match run(cli, has_screen) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            wipe_progress();
            eprintln!("error: {e}");
            ExitCode::from(FAILED)
        }
    }
}

fn run(cli: Cli, has_screen: bool) -> Result<u8, String> {
    let scope = scope(cli.scope)?;
    let path = Case::path()?;
    let is_plain = !has_screen || !std::io::stdin().is_terminal();
    let command = cli.command.unwrap_or(if is_plain { Command::Scan { json: false } } else { Command::Tui });
    let progress = Arc::new(Progress::default());
    if !matches!(command, Command::Tui | Command::Done { .. } | Command::Forget { .. } | Command::Traps { .. }) {
        show_progress(progress.clone());
    }
    match command {
        Command::Tui => {
            if is_plain {
                return Err("the full-screen view needs a terminal. Try burnlist plan".into());
            }
            app::run(Session::open(scope, path)?)?;
            Ok(NOTHING)
        }
        Command::Scan { json } => {
            // Always what is there now, whether or not a plan was started.
            let seen = burnlist::look::look(&scope.machine()?, &scope, &progress);
            let plan = Plan::fresh(seen.scan, seen.traps);
            if json {
                show_json(&plan)?;
            } else {
                show(&view::inventory(&plan, width()))?;
                say("\nWhat to do about it, in order: burnlist plan")?;
            }
            Ok(code(&plan.traps, plan.key_items().next().is_some(), !plan.trouble.is_empty()))
        }
        Command::Plan { json, html } => {
            let plan = Session::open(scope, path)?.plan(&progress)?;
            if json {
                show_json(&plan)?;
            } else if let Some(file) = html {
                save_new(&file, &page::html(&plan, machine::now()))?;
                say(&format!("Saved {}. It holds no keys, but says which ones you have: do not make it public.", file.display()))?;
            } else {
                show(&view::plan(&plan, width()))?;
                if plan.started.is_none() {
                    say("\nTo keep track of what is done: burnlist start. To print this: burnlist plan --html burnlist.html")?;
                }
            }
            Ok(code(&plan.traps, plan.key_items().any(|i| !i.is_done), !plan.trouble.is_empty() && !plan.is_finished()))
        }
        Command::Traps { json } => {
            let found = traps_only(&scope.machine()?, &scope);
            if json {
                print_json(
                    &json!({ "format": 1, "list_date": burnlist::traps::LIST_DATE, "traps": found.found, "not_looked_at": found.trouble }),
                )?;
            } else {
                show(&view::traps(&found, width()))?;
            }
            Ok(code(&found, false, !found.trouble.is_empty()))
        }
        Command::Start => {
            let session = Session::open(scope, path)?;
            if Case::load(&session.path)?.is_some() {
                return Err("a plan was already started. See it with burnlist check, or end it with burnlist forget".into());
            }
            let mut plan = session.plan(&progress)?;
            session.start(&mut plan, machine::now())?;
            show(&view::plan(&plan, width()))?;
            say(&format!("\nProgress is kept in {}. No key is in that file.", session.path.display()))?;
            say("Cancelled one? burnlist done NUMBER. What is left? burnlist check")?;
            Ok(code(&plan.traps, true, false))
        }
        Command::Check { json } => {
            let session = Session::open(scope, path)?;
            if Case::load(&session.path)?.is_none() {
                return Err("no plan was started. Start one with burnlist start".into());
            }
            let plan = session.plan(&progress)?;
            if json {
                show_json(&plan)?;
            } else {
                show(&view::plan(&plan, width()))?;
                if plan.is_finished() {
                    say("\nEvery step is done. To delete the saved progress: burnlist forget")?;
                }
            }
            Ok(code(&plan.traps, !plan.is_finished(), false))
        }
        Command::Done { numbers, undo } => {
            let session = Session::open(scope, path)?;
            for name in session.mark(&numbers, !undo, machine::now())? {
                say(&format!("{} {name}", if undo { "Open again:" } else { "Done:" }))?;
            }
            let left = Case::load(&session.path)?.map_or(0, |c| c.entries.iter().filter(|e| e.done.is_none()).count());
            say(&format!("{} left.", view::count(left, "step", "steps")))?;
            Ok(NOTHING)
        }
        Command::Forget { yes } => {
            if !path.exists() {
                say("There is no saved progress.")?;
                return Ok(NOTHING);
            }
            if !yes {
                if is_plain {
                    return Err("this deletes the saved progress. To do it without being asked, add --yes".into());
                }
                let question = format!("Delete the saved progress in {}? It cannot be undone. [y/N] ", path.display());
                let mut out = anstream::stdout().lock();
                finish(write!(out, "{question}").and_then(|()| out.flush()))?;
                drop(out);
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    say("Nothing was deleted.")?;
                    return Ok(NOTHING);
                }
            }
            std::fs::remove_file(&path).map_err(|e| format!("could not delete {}: {e}", path.display()))?;
            say("Deleted.")?;
            Ok(NOTHING)
        }
    }
}

/// Set when the answer is about to be printed.
static HAS_ANSWER: AtomicBool = AtomicBool::new(false);
/// Held while the progress line is written or wiped.
static LINE: Mutex<bool> = Mutex::new(false);

/// One line that counts, for people who wait longer than a second.
fn show_progress(progress: Arc<Progress>) {
    if !std::io::stderr().is_terminal() {
        return;
    }
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        loop {
            {
                let Ok(mut is_shown) = LINE.lock() else { return };
                if HAS_ANSWER.load(Ordering::Relaxed) {
                    return;
                }
                let _ = write!(std::io::stderr(), "\r{}", progress.text());
                *is_shown = true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
}

fn wipe_progress() {
    HAS_ANSWER.store(true, Ordering::Relaxed);
    if let Ok(mut is_shown) = LINE.lock()
        && std::mem::take(&mut *is_shown)
    {
        let _ = write!(std::io::stderr(), "\r{:70}\r", "");
    }
}

/// Folders as whole paths, so that a saved plan means the same from everywhere.
fn scope(args: ScopeArgs) -> Result<Scope, String> {
    let whole = |path: PathBuf| -> Result<PathBuf, String> {
        if !path.is_dir() {
            return Err(format!("{} is not a folder that can be opened", path.display()));
        }
        std::path::absolute(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let home = args.home.map(whole).transpose()?;
    let also = args.also.into_iter().map(whole).collect::<Result<_, _>>()?;
    let skip = args.skip.into_iter().map(whole).collect::<Result<_, _>>()?;
    Ok(Scope { home, also, skip, chats: args.chats })
}

/// `is_unsure`: something could not be looked at, so finding nothing proves nothing.
fn code(traps: &Traps, has_keys: bool, is_unsure: bool) -> u8 {
    match (traps.found.is_empty(), has_keys) {
        (false, _) => TRAP,
        (true, true) => KEYS,
        (true, false) if is_unsure => FAILED,
        (true, false) => NOTHING,
    }
}

fn show(lines: &[Line]) -> Result<(), String> {
    wipe_progress();
    finish(write!(anstream::stdout().lock(), "{}", view::paint(lines)))
}

fn print_json(value: &serde_json::Value) -> Result<(), String> {
    wipe_progress();
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    finish(writeln!(anstream::stdout().lock(), "{text}"))
}

fn say(text: &str) -> Result<(), String> {
    wipe_progress();
    finish(writeln!(anstream::stdout().lock(), "{text}"))
}

/// `burnlist scan | head` closes the pipe early, which is no error.
fn finish(result: std::io::Result<()>) -> Result<(), String> {
    match result {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(NOTHING.into()),
        other => other.map_err(|e| e.to_string()),
    }
}

fn show_json(plan: &Plan) -> Result<(), String> {
    let of = |i: &Item| {
        let s = i.about();
        json!({
            "n": i.n, "service": i.service, "name": s.name, "step": s.step.title(), "label": i.label,
            "guard": i.is_key().then_some(i.guard), "places": i.places, "expires": i.expires.map(view::day),
            "on_this_computer": match &i.here { Here::Present => json!(true), Here::Gone => json!(false), _ => json!(null) },
            "done": i.is_done, "new": i.is_new, "url": s.url,
        })
    };
    let (keys, steps): (Vec<&Item>, Vec<&Item>) = plan.items.iter().partition(|i| i.is_key());
    print_json(&json!({
        "format": 1,
        "started": plan.started.map(view::day),
        "keys": keys.into_iter().map(of).collect::<Vec<_>>(),
        "steps_for_everyone": steps.into_iter().map(of).collect::<Vec<_>>(),
        "traps": plan.traps.found,
        "learned": plan.learned,
        "left_out": plan.left_out,
        "not_looked_at": plan.trouble,
        "files": plan.files,
        "folders": plan.folders,
    }))
}

/// A new file, never over one that is there.
fn save_new(file: &std::path::Path, text: &str) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(file).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("{} is there already. Choose another name", file.display()),
        _ => format!("could not save {}: {e}", file.display()),
    })?;
    f.write_all(text.as_bytes()).map_err(|e| format!("could not save {}: {e}", file.display()))
}

fn width() -> usize {
    ratatui::crossterm::terminal::size().map_or(90, |(w, _)| w as usize)
}

fn shows_rich_signs() -> bool {
    let has = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    if cfg!(windows) {
        return has("WT_SESSION") || has("TERM_PROGRAM") || has("ALACRITTY_WINDOW_ID");
    }
    let locale = ["LC_ALL", "LC_CTYPE", "LANG"].iter().find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()));
    locale.is_some_and(|name| name.to_lowercase().replace('-', "").contains("utf8"))
        && std::env::var("TERM").is_ok_and(|term| term != "linux")
}
