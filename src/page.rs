//! The plan as one web page, to print or to open on another computer or phone. It loads
//! nothing, and holds names and places of keys but never a key.

use crate::plan::{Item, Plan, parts};
use crate::scan::Guard;
use crate::traps::Danger;
use crate::view::{count, day, place};
use std::fmt::Write as _;

const STYLE: &str = "
:root{color-scheme:light dark;--ink:#1c1b19;--soft:#69645c;--line:#d9d4ca;--paper:#faf8f4;--burn:#b3390f;--ok:#2f6b3a}
@media(prefers-color-scheme:dark){:root{--ink:#ece8e1;--soft:#a49e94;--line:#3b3833;--paper:#191816;--burn:#ff8a5c;--ok:#8ccf98}}
*{box-sizing:border-box}
body{margin:0 auto;padding:32px 20px 64px;max-width:760px;background:var(--paper);color:var(--ink);font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
h1{font-size:28px;line-height:1.2;margin:0 0 8px}
h2{font-size:20px;margin:40px 0 4px;padding-top:16px;border-top:2px solid var(--ink)}
h3{font-size:16px;margin:24px 0 4px}
p{margin:0 0 8px}
.soft,small{color:var(--soft)}
label{display:grid;grid-template-columns:24px 1fr;gap:8px;padding:8px 0;border-bottom:1px solid var(--line)}
input{width:18px;height:18px;margin:4px 0 0;accent-color:var(--ok)}
label:has(:checked) span{text-decoration:line-through;color:var(--soft)}
code{font:13px/1.5 ui-monospace,Consolas,monospace;color:var(--soft);display:block}
ul{margin:8px 0;padding-left:20px}
a{color:inherit}
.trap{border:2px solid var(--burn);padding:16px;margin:16px 0}
.warn{color:var(--burn)}
@media print{body{padding:0;max-width:none;font-size:12px}h3,label{break-inside:avoid}}
";

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn html(plan: &Plan, now: i64) -> String {
    let mut out = String::new();
    let keys = plan.key_items().count();
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <meta name=\"referrer\" content=\"no-referrer\"><title>burnlist: keys to cancel</title><style>{STYLE}</style></head><body>\
         <h1>{} to cancel</h1><p class=\"soft\">Made on {}. This page holds no keys, but it does say which ones you have and where: do not make it public. \
         Ticks are lost when you close the page, so print it or keep it open.</p>",
        count(keys, "key", "keys"),
        day(now)
    );
    for t in &plan.traps.found {
        let _ = write!(out, "<div class=\"trap\"><h3 class=\"warn\">{}</h3>", escape(&t.title));
        for p in &t.places {
            let _ = write!(out, "<code>{}</code>", escape(p));
        }
        out.push_str("<ul>");
        for line in &t.clear {
            let _ = write!(out, "<li>{}</li>", escape(line));
        }
        out.push_str("</ul>");
        if t.danger == Danger::Wiper {
            out.push_str("<p class=\"warn\">Do not cancel any GitHub key until this is gone.</p>");
        }
        out.push_str("</div>");
    }
    for (step, groups) in parts(plan) {
        let _ = write!(out, "<h2>{}</h2><p class=\"soft\">{}</p>", step.title(), step.why());
        for g in groups {
            let s = g.service;
            let _ = write!(out, "<h3>{}</h3><p>{}</p><ul>", s.name, s.opens);
            for line in s.cancel {
                let _ = write!(out, "<li>{}</li>", escape(line));
            }
            for link in [s.url, s.look.filter(|l| l.starts_with("https://"))].into_iter().flatten() {
                let _ = write!(out, "<li><a href=\"{0}\" rel=\"noreferrer\">{0}</a></li>", escape(link));
            }
            out.push_str("</ul>");
            if let Some(trap) = s.trap {
                let _ = write!(out, "<p class=\"warn\">{}</p>", escape(trap));
            }
            for item in g.items {
                row(&mut out, item);
            }
        }
    }
    out.push_str("<p class=\"soft\"><br>Made by burnlist, which looks at known places only. More at github.com/Brutus1066/burnlist</p></body></html>\n");
    out
}

fn row(out: &mut String, item: &Item) {
    let is_checked = if item.is_done { " checked" } else { "" };
    let label = if item.is_key() { &item.label } else { "Done" };
    let guard = if item.is_key() && item.guard != Guard::Plain { format!(" <small>{}</small>", item.guard.text()) } else { String::new() };
    let _ = write!(out, "<label><input type=\"checkbox\"{is_checked}><span>{}. {}{guard}", item.n, escape(label));
    for p in &item.places {
        let _ = write!(out, "<code>{}</code>", escape(&place(p)));
    }
    out.push_str("</span></label>");
}
