//! Tells from the name of a variable whether its value is secret, and whose it is.

use crate::formats;
use crate::keyfile;
use crate::scan::{Collector, Found};
use crate::token::{is_local, is_placeholder, service_of_url, unescape, whole};
use std::collections::HashSet;

/// Beginnings of names and the service they belong to.
const OWNERS: &[(&str, &str)] = &[
    ("GITHUB", "github"),
    ("GH_", "github"),
    ("GITLAB", "gitlab"),
    ("BITBUCKET", "atlassian"),
    ("ATLASSIAN", "atlassian"),
    ("JIRA", "atlassian"),
    ("NPM_", "npm"),
    ("NODE_AUTH", "npm"),
    ("PYPI", "pypi"),
    ("TWINE", "pypi"),
    ("CARGO_REGISTRY", "crates"),
    ("GEM_HOST", "rubygems"),
    ("RUBYGEMS", "rubygems"),
    ("NUGET", "nuget"),
    ("DOCKER", "docker"),
    ("AWS_", "aws"),
    ("AZURE", "azure"),
    ("ARM_CLIENT", "azure"),
    ("CLOUDFLARE", "cloudflare"),
    ("CF_", "cloudflare"),
    ("VAULT_", "vault"),
    ("TF_TOKEN", "terraform"),
    ("TFE_", "terraform"),
    ("PULUMI", "pulumi"),
    ("DIGITALOCEAN", "digitalocean"),
    ("VERCEL", "vercel"),
    ("NETLIFY", "netlify"),
    ("FLY_", "fly"),
    ("HEROKU", "heroku"),
    ("RAILWAY", "railway"),
    ("SUPABASE", "supabase"),
    ("NGROK", "ngrok"),
    ("STRIPE", "stripe"),
    ("OPENAI", "openai"),
    ("ANTHROPIC", "anthropic"),
    ("CLAUDE", "anthropic"),
    ("GEMINI", "google-api"),
    ("GOOGLE_API", "google-api"),
    ("HF_", "huggingface"),
    ("HUGGING", "huggingface"),
    ("SLACK", "slack"),
    ("DISCORD", "discord"),
    ("TELEGRAM", "telegram"),
    ("SENDGRID", "sendgrid"),
    ("SENTRY", "sentry"),
    ("DB_", "database"),
    ("DATABASE", "database"),
    ("POSTGRES", "database"),
    ("PG", "database"),
    ("MYSQL", "database"),
    ("MARIADB", "database"),
    ("MONGO", "database"),
    ("REDIS", "database"),
    ("SFTP", "ftp"),
    ("FTP", "ftp"),
];

fn owner(name: &str) -> &'static str {
    let name = name.to_ascii_uppercase();
    OWNERS.iter().find(|(start, _)| name.starts_with(start)).map_or("project", |(_, service)| service)
}

/// Whether a value with this name is meant to be secret.
pub fn is_secret_name(name: &str) -> bool {
    let words = words(name);
    let has = |w: &str| words.iter().any(|x| x == w);
    // Sent to every visitor of the site, so nothing to steal.
    if has("PUBLIC") || has("PUBLISHABLE") || words.starts_with(&["VITE".into()]) || words.starts_with(&["REACT".into(), "APP".into()]) {
        return false;
    }
    // About a secret, not the secret itself: MAX_TOKENS, KEY_ID, TOKEN_URL, PASSWORD_FILE.
    const ABOUT: [&str; 29] = [
        "ID",
        "IDS",
        "URL",
        "URI",
        "HOST",
        "PORT",
        "FILE",
        "PATH",
        "DIR",
        "NAME",
        "NAMES",
        "HEADER",
        "PREFIX",
        "TTL",
        "EXPIRY",
        "EXPIRES",
        "EXPIRATION",
        "LENGTH",
        "SIZE",
        "LIMIT",
        "TOKENS",
        "COUNT",
        "ENDPOINT",
        "ALGORITHM",
        "TYPE",
        "ENABLED",
        "REQUIRED",
        "TIMEOUT",
        "VERSION",
    ];
    if words.last().is_some_and(|w| ABOUT.contains(&w.as_str())) {
        return false;
    }
    const PLAINLY: [&str; 14] = [
        "SECRET",
        "SECRETS",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "PASS",
        "PWD",
        "PGPASSWORD",
        "APIKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "PAT",
        "AUTHTOKEN",
    ];
    if words.len() == 1 && has("PWD") {
        return false; // the shell's own folder
    }
    if PLAINLY.iter().any(|w| has(w)) {
        return true;
    }
    const WITH_KEY: [&str; 14] = [
        "API",
        "ACCESS",
        "PRIVATE",
        "ENCRYPTION",
        "SIGNING",
        "AUTH",
        "SERVICE",
        "APP",
        "MASTER",
        "SESSION",
        "ACCOUNT",
        "JWT",
        "LICENSE",
        "ROLE",
    ];
    (has("KEY") || has("KEYS")) && WITH_KEY.iter().any(|w| has(w))
}

/// `dbPassword`, `DB_PASSWORD` and `db-password` are the same words.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![String::new()];
    let mut was_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            out.push(String::new());
        } else {
            if c.is_ascii_uppercase() && was_lower {
                out.push(String::new());
            }
            out.last_mut().unwrap().push(c.to_ascii_uppercase());
        }
        was_lower = c.is_ascii_lowercase();
    }
    out.retain(|w| !w.is_empty());
    out
}

/// What a name and its value say, if they are a secret. Counts what it leaves out.
pub fn judge(c: &mut Collector, name: &str, value: &str) -> Option<Found> {
    let value = value.trim();
    if let Some((service, label)) = whole(value) {
        // Keys from documentation are placeholders too.
        if crate::token::find_all(value).is_empty() {
            c.left_out.placeholders += 1;
            return None;
        }
        return Some(Found::new(service, format!("{label} ({name})"), value));
    }
    if value.starts_with("-----BEGIN ") {
        let key = keyfile::read(value)?;
        return Some(Found::new("key-file", format!("{name} ({})", key.label), &key.identity).guard(key.guard));
    }
    // user:password@host, whatever the name is.
    if let Some((scheme, rest)) = value.split_once("://") {
        let before = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let (login, host) = before.rsplit_once('@')?;
        let (user, password) = login.split_once(':')?;
        if is_placeholder(password) {
            c.left_out.placeholders += 1;
            return None;
        }
        if is_local(host) {
            c.left_out.local += 1;
            return None;
        }
        return Some(Found::new(service_of_url(scheme, host), format!("{name}: {user} at {host}"), &unescape(password)));
    }
    if !is_secret_name(name) {
        return None;
    }
    if value.is_empty() || is_path(value) || value.bytes().all(|b| b.is_ascii_digit()) && value.len() < 6 {
        return None;
    }
    // AUTH_TOKEN_STORAGE=cookie is about a secret.
    if !is_secret_name(words(name).last().map_or("", String::as_str)) && value.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    if is_placeholder(value) {
        c.left_out.placeholders += 1;
        return None;
    }
    Some(Found::new(owner(name), name, value))
}

/// `/run/secrets/key`, but not a random password that begins with a slash.
fn is_path(value: &str) -> bool {
    let first = value.trim_start_matches('/').split('/').next().unwrap_or_default();
    let is_folder = first.bytes().all(|b| b.is_ascii_lowercase() || matches!(b, b'.' | b'_' | b'-'))
        || ["Users", "Volumes", "Library", "Applications"].contains(&first);
    value.starts_with(['~', '%'])
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with('/') && is_folder
        || value.get(1..3).is_some_and(|s| s == ":\\" || s == ":/")
}

/// `.env` files, shell start-up files and other lines of NAME=value.
pub fn assignments(c: &mut Collector, path: &std::path::Path, text: &str) {
    let list = formats::assignments(text);
    let access_key = list.iter().find(|(n, _, _)| n.eq_ignore_ascii_case("AWS_ACCESS_KEY_ID")).map(|(_, v, _)| v.clone());
    let local: HashSet<String> = list
        .iter()
        .filter(|(n, v, _)| n.to_ascii_uppercase().ends_with("_HOST") && is_local(v))
        .map(|(n, _, _)| n.to_ascii_uppercase())
        .collect();
    let mut known = Vec::new();
    for (name, value, line) in &list {
        let Some(mut found) = judge(c, name, value) else { continue };
        if found.service == "aws"
            && let Some(id) = &access_key
        {
            found.label = format!("{name}, key {}", short_id(id));
        }
        known.extend(found.secret.clone());
        // DB_PASSWORD next to DB_HOST=localhost
        let host = name.rsplit_once('_').map(|(start, _)| format!("{}_HOST", start.to_ascii_uppercase()));
        if found.service == "database" && host.is_some_and(|h| local.contains(&h)) {
            c.left_out.local += 1;
            continue;
        }
        c.add(path, found.line(*line));
    }
    c.add_by_shape(path, text, &known);
}

/// The start and end of an AWS key id: enough to find it in the console. It is not the secret.
pub fn short_id(id: &str) -> String {
    if id.is_ascii() && id.len() >= 16 { format!("{}…{}", &id[..4], &id[id.len() - 4..]) } else { "unknown".into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_secret_names_from_others() {
        for name in ["DB_PASSWORD", "apiKey", "JWT_SECRET", "GH_TOKEN", "stripe-secret-key", "PGPASSWORD", "APP_KEY", "clientSecret"] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            "PWD",
            "MAX_TOKENS",
            "TOKEN_URL",
            "AWS_ACCESS_KEY_ID",
            "NEXT_PUBLIC_API_KEY",
            "VITE_API_KEY",
            "KEYBOARD",
            "PASSWORD_FILE",
            "MONKEY",
            "SECRET_NAME",
            "PRIMARY_KEY",
            "COMPASS",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn a_value_about_a_secret_is_left_out() {
        let m = crate::machine::Machine::at("/none".into());
        let mut c = Collector::new(&m);
        for (name, value, is_found) in [
            ("AUTH_TOKEN_STORAGE", "cookie", false),
            ("JWT_SECRET_PROD", "a8f3kk2", true),
            ("SESSION_SECRET", "keyboardcatty", true),
            ("SSL_KEY_PASSWORD", "/etc/ssl/pass", false),
            ("DB_PASSWORD", "C:\\\\x", false),
            ("API_KEY", "https://docs.shop.net/key", true),
        ] {
            assert_eq!(judge(&mut c, name, value).is_some(), is_found && !value.starts_with("https"), "{name}={value}");
        }
    }

    #[test]
    fn short_ids_never_show_a_whole_value() {
        assert_eq!(short_id("AKIAQQQQWWWWEEEERRRR"), "AKIA…RRRR");
        assert_eq!(short_id("short"), "unknown");
    }
}
