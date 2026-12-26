//! Small readers for the file formats that programs keep their logins in.

use serde_json::Value;

/// JSON, also with comments and trailing commas as editors write it.
pub fn json(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok().or_else(|| serde_json::from_str(&without_comments(text)).ok())
}

pub fn yaml(text: &str) -> Option<Value> {
    serde_saphyr::from_str(text).ok()
}

pub fn toml(text: &str) -> Option<Value> {
    ::toml::from_str(text).ok()
}

fn without_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            match c {
                '\\' => out.extend(chars.next()),
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match (c, chars.peek()) {
            ('/', Some('/')) => while chars.next_if(|c| *c != '\n').is_some() {},
            ('/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            ('}' | ']', _) => {
                let kept = out.trim_end().len();
                if out[..kept].ends_with(',') {
                    out.truncate(kept - 1);
                }
                out.push(c);
            }
            _ => {
                in_string = c == '"';
                out.push(c);
            }
        }
    }
    out
}

/// `[section]`, `key = value`, in files such as `~/.aws/credentials`: section, key, value, line.
pub fn ini(text: &str) -> Vec<(String, String, String, u32)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.split(']').next()) {
            section = name.trim().to_string();
        } else if let Some((key, value)) = line.split_once('=') {
            out.push((section.clone(), key.trim().to_string(), unquote(value.trim()).to_string(), n as u32 + 1));
        }
    }
    out
}

pub fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value.strip_prefix(quote).and_then(|v| v.strip_suffix(quote)) {
            return inner;
        }
    }
    value
}

/// Every text in a tree, with the path of names that leads to it.
pub fn leaves<'a>(value: &'a Value, path: &mut Vec<String>, found: &mut dyn FnMut(&[String], &'a str)) {
    match value {
        Value::String(s) => found(path, s),
        Value::Array(list) => list.iter().for_each(|v| leaves(v, path, found)),
        Value::Object(map) => {
            for (key, v) in map {
                path.push(key.clone());
                leaves(v, path, found);
                path.pop();
            }
        }
        _ => {}
    }
}

/// `NAME=value` as in `.env` files and shell start-up files: name, value, line.
/// Understands `export`, `set -gx NAME value`, `$env:NAME = "value"` and quotes.
pub fn assignments(text: &str) -> Vec<(String, String, u32)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let mut line = line.trim();
        if line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        for start in ["export ", "declare -x ", "typeset -x ", "set -gx ", "set -Ux ", "set -x ", "setx ", "ENV "] {
            if let Some(rest) = line.strip_prefix(start) {
                line = rest.trim_start();
                break;
            }
        }
        if line.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("$env:")) {
            line = &line[5..];
        }
        let end = line.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))).unwrap_or(line.len());
        let (name, rest) = line.split_at(end);
        let spaced = rest.trim_start();
        let value = match spaced.strip_prefix(['=', ':']) {
            Some(value) => value.trim_start(),
            // fish and setx: a space instead of a sign
            None if rest.len() > spaced.len() && !spaced.is_empty() => spaced,
            None => continue,
        };
        if name.is_empty() || name.starts_with(['-', '.']) {
            continue;
        }
        let value = match pem(value, text, n) {
            Some(whole) => whole,
            None => first_value(value).to_string(),
        };
        out.push((name.to_string(), value, n as u32 + 1));
    }
    out
}

/// A private key in quotes that goes on over the next lines.
fn pem(value: &str, text: &str, line: usize) -> Option<String> {
    let quote = value.chars().next().filter(|q| matches!(q, '"' | '\'' | '`'))?;
    let first = value[1..].strip_prefix("-----BEGIN ").filter(|v| !v.contains(quote))?;
    let mut out = format!("-----BEGIN {first}");
    // The longest key files have a few hundred lines.
    for next in text.lines().skip(line + 1).take(1000) {
        out.push('\n');
        match next.split_once(quote) {
            Some((end, _)) => return Some(out + end),
            None => out.push_str(next),
        }
    }
    None
}

/// The value without its quotes, and without a comment behind it.
fn first_value(value: &str) -> &str {
    for quote in ['"', '\'', '`'] {
        if let Some(rest) = value.strip_prefix(quote) {
            return rest.split(quote).next().unwrap_or(rest);
        }
    }
    value.split(" #").next().unwrap_or(value).trim_end().trim_end_matches([';', ','])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_with_comments_and_commas() {
        let v = json("{ // a\n \"u\": \"http://x/*no*/\", /* b ** */ \"l\": [1, 2, ],\n}").unwrap();
        assert_eq!(v["u"], "http://x/*no*/");
        assert_eq!(v["l"][1], 2);
        assert!(json("{ \"a\": ").is_none());
    }

    #[test]
    fn assignments_in_every_shell() {
        let text = "A=1 # note\nexport B=\"two words\"\nset -gx C three\n$env:D = 'four'\n# E=5\n  F: \"six\",\nG='a#b'\nif x then\nH=a#b";
        let got: Vec<_> = assignments(text).into_iter().filter(|(n, _, _)| n.len() == 1).collect();
        let want =
            [("A", "1", 1), ("B", "two words", 2), ("C", "three", 3), ("D", "four", 4), ("F", "six", 6), ("G", "a#b", 7), ("H", "a#b", 9)];
        assert_eq!(got, want.map(|(n, v, l)| (n.to_string(), v.to_string(), l)));
    }

    #[test]
    fn ini_sections() {
        let got = ini("[a]\nk = v\n; no\n[profile b]\nx=\"y\"\n");
        assert_eq!(got, [("a".into(), "k".into(), "v".into(), 2), ("profile b".into(), "x".into(), "y".into(), 5)]);
    }

    #[test]
    fn yaml_that_expands_without_end_is_refused() {
        let mut bomb = String::from("a: &a [x,x,x,x,x,x,x,x,x]\n");
        for (from, to) in ('a'..='h').zip('b'..='i') {
            bomb.push_str(&format!("{to}: &{to} [{}]\n", vec![format!("*{from}"); 9].join(",")));
        }
        assert!(yaml(&bomb).is_none());
    }
}
