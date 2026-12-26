//! The places where programs keep their logins, in the home folder.

use crate::formats::{self, ini, json, leaves, toml, unquote, yaml};
use crate::keyfile;
use crate::machine::{self, Os};
use crate::names;
use crate::scan::{Collector, Found, Guard};
use crate::secret::Secret;
use crate::service;
use crate::token::{is_local, is_placeholder, service_of_host, unescape};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn all(c: &mut Collector) {
    variables(c);
    git(c);
    packages(c);
    cloud(c);
    hosting(c);
    ai(c);
    ssh(c);
    gnupg(c);
    databases(c);
    shells(c);
    others(c);
    browsers(c);
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, key| v.get(key))?.as_str().filter(|s| !s.trim().is_empty())
}

/// Adds what `find` sees in a file, then whatever else in it has the shape of a key.
fn file(c: &mut Collector, path: &Path, find: impl FnOnce(&str, &mut Collector) -> Option<Vec<Found>>) {
    let Some(text) = c.read(path) else { return };
    let mut known = Vec::new();
    match find(&text, c) {
        Some(list) => {
            for found in list {
                // An empty or `${NPM_TOKEN}` value holds nothing.
                if found.secret.as_ref().is_some_and(|s| is_reference(s.expose())) {
                    continue;
                }
                known.extend(found.secret.clone());
                known.extend(found.with.iter().cloned());
                c.add(path, found);
            }
        }
        None if text.trim().is_empty() => {}
        None => c.note(path, "its format was not understood, so only keys with a known shape were looked for"),
    }
    c.add_by_shape(path, &text, &known);
}

fn is_reference(value: &str) -> bool {
    let v = value.trim();
    v.is_empty()
        || v.starts_with("${")
        || v.starts_with("op://")
        || v.starts_with('$') && v[1..].chars().all(|c| c.is_ascii_uppercase() || c == '_')
}

fn variables(c: &mut Collector) {
    let machine = c.machine;
    let access_key = machine.var("AWS_ACCESS_KEY_ID").map(names::short_id);
    for (name, value) in &machine.vars {
        if let Some(mut found) = names::judge(c, name, value) {
            if let (true, Some(id)) = (found.service == "aws", &access_key) {
                found.label = format!("{name}, key {id}");
            }
            c.add_at(format!("variable {}", machine::clean(name)), found);
        }
    }
}

// ---- Code hosts

fn git(c: &mut Collector) {
    let m = c.machine;
    for path in [m.at_home(".git-credentials"), m.config("git/credentials")] {
        file(c, &path, |text, _| {
            Some(text.lines().enumerate().filter_map(|(n, l)| login_url(l.trim()).map(|f| f.line(n as u32 + 1))).collect())
        });
    }
    let mut configs = vec![m.at_home(".gitconfig"), m.config("git/config")];
    // Git for Windows sets its login keeper here.
    configs.extend(m.var_path("ProgramFiles").map(|p| machine::join(&p, "Git/etc/gitconfig")));
    for path in configs {
        git_config(c, &path);
    }
    for name in [".netrc", "_netrc"] {
        file(c, &m.at_home(name), |text, _| Some(netrc(text)));
    }
    let gh = m.var_path("GH_CONFIG_DIR").unwrap_or_else(|| if m.os == Os::Windows { m.roaming("GitHub CLI") } else { m.config("gh") });
    file(c, &gh.join("hosts.yml"), |text, _| {
        let hosts = yaml(text)?;
        let mut out = Vec::new();
        for (host, entry) in hosts.as_object()? {
            let service = if host == "github.com" { "github" } else { "git" };
            let user = str_at(entry, &["user"]).unwrap_or("unknown user");
            let users = entry.get("users").and_then(Value::as_object);
            let mut is_stored = false;
            let named = users.into_iter().flatten().map(|(name, v)| (name.as_str(), v));
            for (name, v) in named.chain([(user, entry)]) {
                if let Some(token) = str_at(v, &["oauth_token"]) {
                    is_stored = true;
                    out.push(Found::new(service, format!("gh, {name} at {host}"), token));
                }
            }
            if !is_stored {
                // Every account that is signed in, not only the one in use.
                let mut names: Vec<&str> = users.into_iter().flatten().map(|(name, _)| name.as_str()).chain([user]).collect();
                names.sort_unstable();
                names.dedup();
                out.extend(names.iter().map(|name| Found::unseen(service, format!("gh, {name} at {host}"), Guard::Keychain)));
            }
        }
        Some(out)
    });
    let glab = m.var_path("GLAB_CONFIG_DIR").unwrap_or_else(|| m.config("glab-cli"));
    for path in [glab.join("config.yml"), m.app("glab-cli/config.yml")] {
        file(c, &path, |text, _| {
            let hosts = yaml(text)?;
            let hosts = hosts.get("hosts")?.as_object()?;
            Some(
                hosts
                    .iter()
                    .filter_map(|(host, v)| {
                        Some(Found::new(service_of_host(host).unwrap_or("git"), format!("glab, {host}"), str_at(v, &["token"])?))
                    })
                    .collect(),
            )
        });
    }
}

/// `https://user:password@host`
fn login_url(line: &str) -> Option<Found> {
    let (_, rest) = line.split_once("://")?;
    let (login, host) = rest.split('/').next()?.rsplit_once('@')?;
    let service = service_of_host(host).unwrap_or("git");
    match login.split_once(':') {
        Some((user, password)) if !password.is_empty() => {
            Some(Found::new(service, format!("{} at {host}", unescape(user)), &unescape(password)))
        }
        // https://TOKEN@host: a long name without a password is a token.
        _ => {
            let token = login.trim_end_matches(':');
            let is_token = token.len() >= 20
                && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && token.bytes().any(|b| b.is_ascii_digit());
            is_token.then(|| Found::new(service, format!("token at {host}"), token))
        }
    }
}

/// Settings of git: who you are, and passwords inside addresses.
pub fn git_config(c: &mut Collector, path: &Path) {
    let Some(text) = c.read(path) else { return };
    let mut known = Vec::new();
    for (section, key, value, line) in ini(&text) {
        if section == "user" && key.eq_ignore_ascii_case("email") && value.contains('@') {
            c.learned.emails.insert(machine::clean(&value));
        }
        for part in [section.split('"').nth(1).unwrap_or_default(), value.as_str()] {
            if let Some(found) = login_url(part) {
                known.extend(found.secret.clone());
                c.add(path, found.line(line));
            }
        }
        if section.starts_with("credential") && key == "helper" {
            // Written as a name, or as the path of a program.
            let name = value
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&value)
                .trim_end_matches(".exe")
                .trim_start_matches("git-credential-")
                .to_string();
            if matches!(name.as_str(), "manager" | "manager-core" | "osxkeychain" | "wincred" | "libsecret") {
                c.add(path, Found::unseen("git", format!("git logins kept by {name}"), Guard::Keychain).line(line));
            }
        }
        // Set by `actions/checkout` and by people who follow old advice.
        if key.eq_ignore_ascii_case("extraheader")
            && let Some(found) = basic_header(&value, &section)
        {
            known.extend(found.secret.clone());
            c.add(path, found.line(line));
        }
    }
    c.add_by_shape(path, &text, &known);
}

fn basic_header(value: &str, section: &str) -> Option<Found> {
    let at = value.to_ascii_lowercase().find("basic ")?;
    let (_, password) = basic(value[at + 6..].trim())?;
    let host = section.split("://").nth(1).and_then(|s| s.split(['/', '"']).next()).unwrap_or("a git server");
    Some(Found::new(service_of_host(host).unwrap_or("git"), format!("header for {host}"), &password))
}

/// `user:password` in base64.
fn basic(text: &str) -> Option<(String, String)> {
    let bytes = STANDARD.decode(text).ok()?;
    let (user, password) = std::str::from_utf8(&bytes).ok()?.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

fn netrc(text: &str) -> Vec<Found> {
    let mut out = Vec::new();
    let (mut host, mut user) = (String::new(), String::new());
    let mut words = text.lines().enumerate().flat_map(|(n, l)| {
        let l = if l.trim_start().starts_with('#') { "" } else { l };
        l.split_whitespace().map(move |w| (n as u32 + 1, w))
    });
    while let Some((_, word)) = words.next() {
        match word {
            "machine" => {
                host = words.next().map(|w| w.1).unwrap_or_default().to_string();
                user.clear();
            }
            "default" => (host, user) = ("any host".into(), String::new()),
            "login" => user = words.next().map(|w| w.1).unwrap_or_default().to_string(),
            "password" => {
                if let Some((line, value)) = words.next() {
                    let service = service_of_host(&host).unwrap_or("other");
                    out.push(Found::new(service, format!("{user} at {host}"), unquote(value)).line(line));
                }
            }
            _ => {}
        }
    }
    out
}

// ---- Packages

fn packages(c: &mut Collector) {
    let m = c.machine;
    let npmrc = m.var_path("NPM_CONFIG_USERCONFIG").unwrap_or_else(|| m.at_home(".npmrc"));
    self::npmrc(c, &npmrc);
    self::npmrc(c, &m.at_home(".npmrc"));
    // pnpm 11 and later keep registry logins here.
    for path in [m.app("pnpm/auth.ini"), m.app("pnpm/rc"), m.config("pnpm/rc"), m.local("pnpm/config/rc")] {
        self::npmrc(c, &path);
    }
    yarnrc(c, &m.at_home(".yarnrc.yml"));
    pypirc(c, &m.at_home(".pypirc"));
    let cargo = m.var_path("CARGO_HOME").unwrap_or_else(|| m.at_home(".cargo"));
    for name in ["credentials.toml", "credentials"] {
        file(c, &cargo.join(name), |text, _| {
            let v = toml(text)?;
            let mut out: Vec<_> = str_at(&v, &["registry", "token"]).map(|t| Found::new("crates", "cargo login", t)).into_iter().collect();
            for (name, r) in v.get("registries").and_then(Value::as_object).into_iter().flatten() {
                let service = if name == "crates-io" { "crates" } else { "packages" };
                out.extend(str_at(r, &["token"]).map(|t| Found::new(service, format!("cargo, {name}"), t)));
            }
            Some(out)
        });
    }
    for path in [m.at_home(".gem/credentials"), m.data("gem/credentials")] {
        file(c, &path, |text, _| {
            let v = yaml(text)?;
            Some(
                v.as_object()?
                    .iter()
                    .filter_map(|(k, v)| {
                        let name = k.trim_start_matches(':');
                        Some(Found::new(
                            if name == "rubygems_api_key" { "rubygems" } else { "packages" },
                            format!("gem, {name}"),
                            v.as_str()?,
                        ))
                    })
                    .collect(),
            )
        });
    }
    let bundle = m.var_path("BUNDLE_USER_CONFIG").unwrap_or_else(|| m.at_home(".bundle/config"));
    file(c, &bundle, |text, _| {
        let v = yaml(text)?;
        Some(
            v.as_object()?
                .iter()
                .filter_map(|(k, v)| {
                    let host = k.strip_prefix("BUNDLE_")?.replace("___", "-").replace("__", ".").to_ascii_lowercase();
                    let password = v.as_str()?.split_once(':')?.1;
                    host.contains('.').then(|| Found::new("packages", format!("bundler, {host}"), password))
                })
                .collect(),
        )
    });
    for path in [m.roaming("NuGet/NuGet.Config"), m.at_home(".nuget/NuGet/NuGet.Config"), m.config("NuGet/NuGet.Config")] {
        nuget(c, &path);
    }
    let composer =
        m.var_path("COMPOSER_HOME").unwrap_or_else(|| if m.os == Os::Windows { m.roaming("Composer") } else { m.config("composer") });
    for path in [composer.join("auth.json"), m.at_home(".composer/auth.json")] {
        composer_auth(c, &path);
    }
    file(c, &m.at_home(".m2/settings.xml"), |text, _| {
        let mut out = Vec::new();
        for (block, line) in between(text, "<server>", "</server>") {
            let id = between(&block, "<id>", "</id>").first().map_or("?".into(), |x| x.0.trim().to_string());
            for (password, extra) in between(&block, "<password>", "</password>") {
                // `{...}` is encrypted, with a key next to it in settings-security.xml.
                out.push(Found::new("packages", format!("Maven, {id}"), &xml(&password)).line(line + extra - 1));
            }
        }
        Some(out)
    });
    let gradle = m.var_path("GRADLE_USER_HOME").unwrap_or_else(|| m.at_home(".gradle"));
    if let Some(text) = c.read(&gradle.join("gradle.properties")) {
        names::assignments(c, &gradle.join("gradle.properties"), &text);
    }
    let docker = m.var_path("DOCKER_CONFIG").unwrap_or_else(|| m.at_home(".docker"));
    docker_config(c, &docker.join("config.json"));
    docker_config(c, &m.config("containers/auth.json"));
}

pub fn npmrc(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let mut out = Vec::new();
        for (_, key, value, line) in ini(text) {
            let (scope, name) = key.rsplit_once(':').unwrap_or(("", &key));
            let host = scope.trim_start_matches("//").split('/').next().unwrap_or_default();
            let service = if host.is_empty() { "npm" } else { service_of_host(host).unwrap_or("packages") };
            let label = if host.is_empty() { "login".to_string() } else { format!("login at {host}") };
            match name {
                "_authToken" => out.push(Found::new(service, label, &value).line(line)),
                "_password" => {
                    let plain = STANDARD.decode(&value).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or(value);
                    out.push(Found::new(service, label, &plain).line(line));
                }
                "_auth" => {
                    let plain = basic(&value).map_or(value, |(_, p)| p);
                    out.push(Found::new(service, label, &plain).line(line));
                }
                _ => {}
            }
        }
        Some(out)
    });
}

pub fn yarnrc(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let v = yaml(text)?;
        let mut out = Vec::new();
        leaves(&v, &mut Vec::new(), &mut |names, value| {
            let name = names.last().map(String::as_str).unwrap_or_default();
            if name == "npmAuthToken" || name == "npmAuthIdent" {
                let host = names.iter().find_map(|n| n.trim_start_matches("https:").strip_prefix("//")).unwrap_or("npm registry");
                let password = value.split_once(':').filter(|_| name == "npmAuthIdent").map_or(value, |(_, p)| p);
                out.push(Found::new(service_of_host(host).unwrap_or("packages"), format!("yarn, {host}"), password));
            }
        });
        Some(out)
    });
}

pub fn pypirc(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let list = ini(text);
        Some(
            list.iter()
                .filter(|(_, key, _, _)| key == "password")
                .map(|(section, _, value, line)| {
                    let service = if section == "pypi" || section == "testpypi" { "pypi" } else { "packages" };
                    Found::new(service, format!("twine, {section}"), value).line(*line)
                })
                .collect(),
        )
    });
}

pub fn nuget(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let mut out = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let low = line.to_ascii_lowercase();
            let Some(value) = attribute(line, "value") else { continue };
            // The key of <Password> and <apikeys> is encrypted for this Windows user, which
            // a program that runs as that user can undo.
            if low.contains("\"cleartextpassword\"") || low.contains("\"password\"") {
                out.push(Found::new("nuget", "password for a feed", &xml(&value)).line(n as u32 + 1));
            }
        }
        for (block, start) in between(text, "<apikeys>", "</apikeys>") {
            for (n, line) in block.lines().enumerate() {
                if let (Some(key), Some(value)) = (attribute(line, "key"), attribute(line, "value")) {
                    let host = key.split("://").nth(1).unwrap_or(&key).split('/').next().unwrap_or_default().to_string();
                    out.push(
                        Found::new(service_of_host(&host).unwrap_or("packages"), format!("API key for {host}"), &value)
                            .line(start + n as u32),
                    );
                }
            }
        }
        Some(out)
    });
}

pub fn composer_auth(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let v = json(text)?;
        let mut out = Vec::new();
        for (kind, hosts) in v.as_object()? {
            for (host, entry) in hosts.as_object().into_iter().flatten() {
                let secret = match kind.as_str() {
                    "http-basic" => str_at(entry, &["password"]),
                    "bitbucket-oauth" => str_at(entry, &["consumer-secret"]),
                    _ => entry.as_str().or_else(|| str_at(entry, &["token"])),
                };
                out.extend(secret.map(|s| Found::new(service_of_host(host).unwrap_or("packages"), format!("Composer, {host}"), s)));
            }
        }
        Some(out)
    });
}

fn docker_config(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let v = json(text)?;
        let mut out = Vec::new();
        let helper = str_at(&v, &["credsStore"]);
        let helpers = v.get("credHelpers").and_then(Value::as_object);
        for (host, entry) in v.get("auths").and_then(Value::as_object).into_iter().flatten() {
            let name = host.trim_start_matches("https://").split('/').next().unwrap_or(host);
            let service = service_of_host(name).filter(|s| *s != "docker").unwrap_or("docker");
            let label = |user: &str| if user.is_empty() { format!("login at {name}") } else { format!("{user} at {name}") };
            if let Some((user, password)) = str_at(entry, &["auth"]).and_then(basic) {
                let secret = str_at(entry, &["identitytoken"]).unwrap_or(&password);
                out.push(Found::new(service, label(&user), secret));
            } else if helper.is_some() || helpers.is_some_and(|h| h.contains_key(host)) {
                out.push(Found::unseen(service, label(""), Guard::Keychain));
            }
        }
        Some(out)
    });
}

/// Every text between two marks, with the line it starts on.
fn between(text: &str, start: &str, end: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(from) = text[at..].find(start).map(|i| at + i + start.len()) {
        let Some(to) = text[from..].find(end).map(|i| from + i) else { break };
        out.push((text[from..to].to_string(), text[..from].matches('\n').count() as u32 + 1));
        at = to + end.len();
    }
    out
}

fn attribute(line: &str, name: &str) -> Option<String> {
    let at = line.find(&format!(" {name}=\""))? + name.len() + 3;
    line[at..].split('"').next().map(str::to_string).filter(|v| !v.is_empty())
}

fn xml(text: &str) -> String {
    text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

// ---- Cloud

fn cloud(c: &mut Collector) {
    let m = c.machine;
    let paths = [
        m.var_path("AWS_SHARED_CREDENTIALS_FILE").unwrap_or_else(|| m.at_home(".aws/credentials")),
        m.var_path("AWS_CONFIG_FILE").unwrap_or_else(|| m.at_home(".aws/config")),
    ];
    for path in paths {
        file(c, &path, |text, _| {
            let list = ini(text);
            let mut out = Vec::new();
            for (section, key, value, line) in &list {
                if !key.eq_ignore_ascii_case("aws_secret_access_key") {
                    continue;
                }
                let id = list
                    .iter()
                    .find(|(s, k, _, _)| s == section && k.eq_ignore_ascii_case("aws_access_key_id"))
                    .map_or("unknown".into(), |x| names::short_id(&x.2));
                out.push(Found::new("aws", format!("profile {}, key {id}", section.trim_start_matches("profile ")), value).line(*line));
            }
            Some(out)
        });
    }
    for path in listing(c, &m.at_home(".aws/sso/cache"), "json") {
        file(c, &path, |text, _| {
            let v = json(text)?;
            let host =
                str_at(&v, &["startUrl"]).and_then(|u| u.split("://").nth(1)).and_then(|u| u.split('/').next()).unwrap_or("a saved login");
            // The refresh token outlives the access token.
            let (secret, ends) = match str_at(&v, &["refreshToken"]) {
                Some(refresh) => (refresh, str_at(&v, &["registrationExpiresAt"])),
                None => (str_at(&v, &["accessToken"])?, str_at(&v, &["expiresAt"])),
            };
            Some(vec![Found::new("aws-sso", format!("sign-in at {host}"), secret).expires(ends.and_then(seconds))])
        });
    }
    for path in listing(c, &m.at_home(".aws/cli/cache"), "json") {
        file(c, &path, |text, _| {
            let v = json(text)?;
            let ends = str_at(&v, &["Credentials", "Expiration"]).and_then(seconds);
            Some(vec![Found::new("aws", "temporary role login", str_at(&v, &["Credentials", "SecretAccessKey"])?).expires(ends)])
        });
    }

    let gcloud =
        m.var_path("CLOUDSDK_CONFIG").unwrap_or_else(|| if m.os == Os::Windows { m.roaming("gcloud") } else { m.config("gcloud") });
    google_json(c, &gcloud.join("application_default_credentials.json"), "application default login");
    if let Some(path) = m.var_path("GOOGLE_APPLICATION_CREDENTIALS") {
        google_json(c, &path, "from GOOGLE_APPLICATION_CREDENTIALS");
    }
    // A database file, so the login itself is not read.
    let store = gcloud.join("credentials.db");
    if store.is_file() {
        c.add(&store, Found::unseen("gcloud", "gcloud login", Guard::Plain));
    }

    let azure = m.var_path("AZURE_CONFIG_DIR").unwrap_or_else(|| m.at_home(".azure"));
    file(c, &azure.join("msal_token_cache.json"), |text, _| {
        let v = json(text)?;
        let tokens = v.get("RefreshToken").and_then(Value::as_object);
        Some(tokens.into_iter().flatten().filter_map(|(_, t)| Some(Found::new("azure", "az login", str_at(t, &["secret"])?))).collect())
    });
    file(c, &azure.join("service_principal_entries.json"), |text, _| {
        let v = json(text)?;
        let list = v.as_array()?;
        Some(list.iter().filter_map(|e| Some(Found::new("azure", "service principal", str_at(e, &["client_secret"])?))).collect())
    });
    for name in ["msal_token_cache.bin", "service_principal_entries.bin"] {
        if azure.join(name).is_file() {
            c.add(&azure.join(name), Found::unseen("azure", "az login", Guard::Keychain));
        }
    }

    match m.var("KUBECONFIG") {
        Some(list) => std::env::split_paths(list).for_each(|p| kubeconfig(c, &p)),
        None => kubeconfig(c, &m.at_home(".kube/config")),
    }
    for path in [m.at_home(".terraform.d/credentials.tfrc.json"), m.roaming("terraform.d/credentials.tfrc.json")] {
        file(c, &path, |text, _| {
            let v = json(text)?;
            let hosts = v.get("credentials")?.as_object()?;
            Some(
                hosts
                    .iter()
                    .filter_map(|(host, e)| Some(Found::new("terraform", format!("login at {host}"), str_at(e, &["token"])?)))
                    .collect(),
            )
        });
    }
    for path in [m.at_home(".terraformrc"), m.roaming("terraform.rc")] {
        file(c, &path, |text, _| {
            // credentials "app.terraform.io" { token = "..." }
            let list = formats::assignments(text);
            Some(
                list.iter()
                    .filter(|(name, value, _)| name == "token" && !is_placeholder(value))
                    .map(|(_, value, line)| Found::new("terraform", "terraform login", value).line(*line))
                    .collect(),
            )
        });
    }
    let pulumi = m.var_path("PULUMI_HOME").unwrap_or_else(|| m.at_home(".pulumi"));
    file(c, &pulumi.join("credentials.json"), |text, _| {
        let v = json(text)?;
        let tokens = v.get("accessTokens").and_then(Value::as_object);
        Some(
            tokens
                .into_iter()
                .flatten()
                .filter_map(|(url, t)| Some(Found::new("pulumi", format!("login at {}", url.split("://").last()?), t.as_str()?)))
                .collect(),
        )
    });
    whole_file(c, &m.at_home(".vault-token"), "vault", "vault login");
}

pub fn google_json(c: &mut Collector, path: &Path, label: &str) {
    file(c, path, |text, _| {
        let v = json(text)?;
        Some(google(&v, label).into_iter().collect())
    });
}

/// A service account key, a saved user login or the secret of an app.
fn google(v: &Value, label: &str) -> Option<Found> {
    match str_at(v, &["type"]) {
        Some("service_account") => {
            Some(Found::new("gcp-key", str_at(v, &["client_email"]).unwrap_or(label), &pem_identity(str_at(v, &["private_key"])?)))
        }
        Some("authorized_user") => Some(Found::new("gcloud", label, str_at(v, &["refresh_token"])?).with(str_at(v, &["client_secret"]))),
        _ => {
            let app = v.get("installed").or_else(|| v.get("web"))?;
            Some(Found::new("google-login", "OAuth client secret", str_at(app, &["client_secret"])?))
        }
    }
}

/// The same key can be written with other line breaks.
fn pem_identity(text: &str) -> String {
    keyfile::read(text).map_or_else(|| text.to_string(), |k| k.identity)
}

pub fn kubeconfig(c: &mut Collector, path: &Path) {
    file(c, path, |text, _| {
        let v = yaml(text)?;
        let mut out = Vec::new();
        for entry in v.get("users").and_then(Value::as_array).into_iter().flatten() {
            let name = str_at(entry, &["name"]).unwrap_or("unnamed");
            let label = format!("user {name}");
            for key in ["token", "password", "client-key-data"] {
                out.extend(str_at(entry, &["user", key]).map(|s| Found::new("kubernetes", label.clone(), s)));
            }
            out.extend(
                str_at(entry, &["user", "auth-provider", "config", "refresh-token"]).map(|s| Found::new("kubernetes", label.clone(), s)),
            );
        }
        Some(out)
    });
}

// ---- Hosting

fn hosting(c: &mut Collector) {
    let m = c.machine;
    let wrangler = ["config/default.toml"];
    let bases =
        [m.at_home(".wrangler"), m.config(".wrangler"), m.roaming("xdg.config/.wrangler"), m.at_home("Library/Preferences/.wrangler")];
    for path in bases.iter().flat_map(|b| wrangler.iter().map(|w| machine::join(b, w))) {
        file(c, &path, |text, c| {
            let v = toml(text)?;
            let mut out: Vec<_> =
                str_at(&v, &["api_token"]).map(|t| Found::new("cloudflare", "wrangler API token", t)).into_iter().collect();
            if let Some(refresh) = str_at(&v, &["refresh_token"]) {
                out.push(Found::new("cloudflare", "wrangler login", refresh).with(str_at(&v, &["oauth_token"])));
            } else if let Some(token) = str_at(&v, &["oauth_token"]) {
                let ends = v.get("expiration_time").and_then(|e| e.as_str()).and_then(seconds);
                out.push(Found::new("cloudflare", "wrangler login", token).expires(ends));
            }
            let _ = c;
            Some(out)
        });
    }
    let cloudflared = m.at_home(".cloudflared");
    if let Some(text) = c.read(&cloudflared.join("cert.pem")) {
        // Holds an API token between its own BEGIN and END lines.
        let is_token = text.contains("TUNNEL TOKEN");
        if is_token || text.contains("PRIVATE KEY") {
            c.add(&cloudflared.join("cert.pem"), Found::new("cloudflare", "tunnel login of cloudflared", &text));
        }
    }
    for path in listing(c, &cloudflared, "json") {
        file(c, &path, |text, _| {
            let v = json(text)?;
            Some(vec![Found::new("cloudflare", "key of a tunnel", str_at(&v, &["TunnelSecret"])?)])
        });
    }
    file(c, &m.app("doctl/config.yaml"), |text, _| {
        let v = yaml(text)?;
        let mut out: Vec<_> = str_at(&v, &["access-token"]).map(|t| Found::new("digitalocean", "doctl login", t)).into_iter().collect();
        for (name, t) in v.get("auth-contexts").and_then(Value::as_object).into_iter().flatten() {
            out.extend(t.as_str().map(|t| Found::new("digitalocean", format!("doctl, {name}"), t)));
        }
        Some(out)
    });
    file(c, &m.at_home(".fly/config.yml"), |text, _| {
        Some(str_at(&yaml(text)?, &["access_token"]).map(|t| Found::new("fly", "fly login", t)).into_iter().collect())
    });
    for path in [
        m.data("com.vercel.cli/auth.json"),
        m.support("com.vercel.cli/auth.json"),
        m.roaming("com.vercel.cli/Data/auth.json"),
        m.roaming("xdg.data/com.vercel.cli/auth.json"),
    ] {
        file(c, &path, |text, _| {
            let v = json(text)?;
            Some(
                str_at(&v, &["refreshToken"])
                    .or_else(|| str_at(&v, &["token"]))
                    .map(|t| Found::new("vercel", "vercel login", t).with(str_at(&v, &["token"])))
                    .into_iter()
                    .collect(),
            )
        });
    }
    for path in
        [m.config("netlify/config.json"), m.at_home("Library/Preferences/netlify/config.json"), m.roaming("netlify/Config/config.json")]
    {
        file(c, &path, |text, _| {
            let v = json(text)?;
            let users = v.get("users").and_then(Value::as_object);
            Some(
                users
                    .into_iter()
                    .flatten()
                    .filter_map(|(_, u)| Some(Found::new("netlify", "netlify login", str_at(u, &["auth", "token"])?)))
                    .collect(),
            )
        });
    }
    file(c, &m.at_home(".railway/config.json"), |text, _| {
        let v = json(text)?;
        let user = v.get("user")?;
        Some(
            ["refreshToken", "accessToken", "token"]
                .iter()
                .find_map(|k| str_at(user, &[k]))
                .map(|t| Found::new("railway", "railway login", t))
                .into_iter()
                .collect(),
        )
    });
    whole_file(c, &m.at_home(".supabase/access-token"), "supabase", "supabase login");
    for path in [m.config("ngrok/ngrok.yml"), m.support("ngrok/ngrok.yml"), m.local("ngrok/ngrok.yml"), m.at_home(".ngrok2/ngrok.yml")] {
        file(c, &path, |text, _| {
            let v = yaml(text)?;
            let mut out: Vec<_> = str_at(&v, &["authtoken"])
                .or_else(|| str_at(&v, &["agent", "authtoken"]))
                .map(|t| Found::new("ngrok", "authtoken", t))
                .into_iter()
                .collect();
            out.extend(str_at(&v, &["agent", "api_key"]).or_else(|| str_at(&v, &["api_key"])).map(|t| Found::new("ngrok", "API key", t)));
            Some(out)
        });
    }
    for path in [m.config("rclone/rclone.conf"), m.roaming("rclone/rclone.conf"), m.at_home(".rclone.conf")] {
        rclone(c, &path);
    }
}

fn rclone(c: &mut Collector, path: &Path) {
    file(c, path, |text, c| {
        if text.contains("RCLONE_ENCRYPT_V0:") {
            c.add(path, Found::unseen("storage", "rclone settings", Guard::Passphrase));
            return Some(vec![]);
        }
        let mut out = Vec::new();
        for (section, key, value, line) in ini(text) {
            let is_secret = matches!(
                key.as_str(),
                "pass"
                    | "password"
                    | "password2"
                    | "token"
                    | "secret_access_key"
                    | "key"
                    | "client_secret"
                    | "service_account_credentials"
                    | "api_key"
                    | "bearer_token"
                    | "key_file_pass"
            );
            if is_secret && !value.is_empty() {
                // The access token inside changes every hour; the refresh token does not.
                let secret = json(&value).and_then(|v| str_at(&v, &["refresh_token"]).map(str::to_string)).unwrap_or(value);
                out.push(Found::new("storage", format!("{section} ({key})"), &secret).line(line));
            }
        }
        Some(out)
    });
}

// ---- AI tools

fn ai(c: &mut Collector) {
    let m = c.machine;
    let claude = m.var_path("CLAUDE_CONFIG_DIR").unwrap_or_else(|| m.at_home(".claude"));
    file(c, &claude.join(".credentials.json"), |text, c| {
        let v = json(text)?;
        let mut out: Vec<_> = ["refreshToken", "accessToken"]
            .iter()
            .find_map(|k| str_at(&v, &["claudeAiOauth", k]))
            .map(|t| Found::new("anthropic", "Claude Code login", t).with(str_at(&v, &["claudeAiOauth", "accessToken"])))
            .into_iter()
            .collect();
        for (name, server) in v.get("mcpOAuth").and_then(Value::as_object).into_iter().flatten() {
            let name = name.split('|').next().unwrap_or(name);
            out.extend(
                ["refreshToken", "accessToken"]
                    .iter()
                    .find_map(|k| str_at(server, &[k]))
                    .map(|t| Found::new("ai-tool", format!("MCP server {name}, from Claude Code"), t)),
            );
        }
        let _ = c;
        Some(out)
    });
    let codex = m.var_path("CODEX_HOME").unwrap_or_else(|| m.at_home(".codex"));
    file(c, &codex.join("auth.json"), |text, _| {
        let v = json(text)?;
        let mut out: Vec<_> =
            str_at(&v, &["tokens", "refresh_token"]).map(|t| Found::new("openai", "Codex login", t)).into_iter().collect();
        out.extend(str_at(&v, &["OPENAI_API_KEY"]).map(|t| Found::new("openai", "API key of Codex", t)));
        Some(out)
    });
    file(c, &m.at_home(".gemini/oauth_creds.json"), |text, _| {
        let v = json(text)?;
        Some(vec![Found::new("google-login", "Gemini CLI login", str_at(&v, &["refresh_token"])?).with(str_at(&v, &["access_token"]))])
    });
    file(c, &m.data("opencode/auth.json"), |text, _| {
        let v = json(text)?;
        let list = v.as_object()?;
        Some(
            list.iter()
                .filter_map(|(name, e)| {
                    let secret = ["refresh", "key", "access"].iter().find_map(|k| str_at(e, &[k]))?;
                    let service = match name.as_str() {
                        "anthropic" | "openai" => service::get(name).id,
                        "github-copilot" => "github",
                        "google" => "google-api",
                        _ => "ai-tool",
                    };
                    Some(Found::new(service, format!("OpenCode, {name}"), secret))
                })
                .collect(),
        )
    });
    for name in ["hosts.json", "apps.json"] {
        let base = if m.os == Os::Windows { m.local("github-copilot") } else { m.config("github-copilot") };
        file(c, &base.join(name), |text, _| {
            let v = json(text)?;
            Some(
                v.as_object()?
                    .iter()
                    .filter_map(|(_, e)| Some(Found::new("github", "Copilot login", str_at(e, &["oauth_token"])?)))
                    .collect(),
            )
        });
    }
    for path in [m.at_home(".cache/huggingface/token"), m.at_home(".huggingface/token")] {
        whole_file(c, &path, "huggingface", "hf login");
    }
    if let Some(home) = m.var_path("HF_HOME") {
        whole_file(c, &home.join("token"), "huggingface", "hf login");
    }
    file(c, &m.at_home(".cache/huggingface/stored_tokens"), |text, _| {
        Some(
            ini(text)
                .into_iter()
                .filter(|x| x.1 == "hf_token")
                .map(|(s, _, v, l)| Found::new("huggingface", format!("hf login {s}"), &v).line(l))
                .collect(),
        )
    });
    // Settings with MCP servers, whose keys stand in `env`, `headers` or in the command.
    let settings: Vec<PathBuf> = [
        claude.join("settings.json"),
        claude.join("settings.local.json"),
        m.at_home(".claude.json"),
        m.app("Claude/claude_desktop_config.json"),
        m.at_home(".cursor/mcp.json"),
        m.app("Code/User/mcp.json"),
        m.app("Code/User/settings.json"),
        m.app("Cursor/User/settings.json"),
        m.at_home(".codeium/windsurf/mcp_config.json"),
        m.at_home(".gemini/settings.json"),
        m.at_home(".copilot/mcp-config.json"),
        m.config("opencode/opencode.json"),
        m.config("zed/settings.json"),
        m.at_home(".continue/config.json"),
    ]
    .into();
    for path in settings {
        settings_file(c, &path);
    }
    for path in [codex.join("config.toml"), m.at_home(".continue/config.yaml"), m.at_home(".aider.conf.yml")] {
        settings_file(c, &path);
    }
}

/// A settings file in which any value may be a key: judged by its name and shape.
pub fn settings_file(c: &mut Collector, path: &Path) {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
    file(c, path, |text, c| {
        let v = match extension.as_str() {
            "toml" => toml(text)?,
            "yml" | "yaml" => yaml(text)?,
            _ => json(text)?,
        };
        let mut list: Vec<(Vec<String>, String)> = Vec::new();
        leaves(&v, &mut Vec::new(), &mut |names, value| list.push((names.to_vec(), value.to_string())));
        let mut out = Vec::new();
        for (path, value) in list {
            let name = path.last().map(String::as_str).unwrap_or_default();
            // A header: `Authorization: Bearer abc`
            let is_header = name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("x-api-key");
            let bare = value.strip_prefix("Bearer ").or_else(|| value.strip_prefix("token ")).unwrap_or(&value);
            let owner = path
                .iter()
                .rev()
                .skip(1)
                .find(|p| !matches!(p.as_str(), "env" | "headers" | "http_headers" | "requestInit"))
                .map(String::as_str);
            if is_header && !is_placeholder(bare) && crate::token::whole(bare).is_none() {
                out.push(Found::new("ai-tool", format!("header for {}", owner.unwrap_or("a server")), bare));
            } else if let Some(mut found) = names::judge(c, name, bare) {
                // Editors have settings called "token" that are about colours and words.
                let is_random = bare.len() >= 8
                    && !bare.contains(char::is_whitespace)
                    && (bare.bytes().any(|b| b.is_ascii_digit()) || bare.bytes().any(|b| b.is_ascii_uppercase()));
                if found.service == "project" && !is_random {
                    continue;
                }
                if let Some(owner) = owner {
                    found.label = format!("{} in {owner}", found.label);
                }
                out.push(found);
            }
        }
        Some(out)
    });
}

// ---- SSH and signing

fn ssh(c: &mut Collector) {
    let m = c.machine;
    let folder = m.at_home(".ssh");
    let mut paths = Vec::new();
    let mut open = vec![(folder, 0)];
    while let Some((folder, depth)) = open.pop() {
        match std::fs::read_dir(&folder) {
            Ok(list) => {
                for entry in list.flatten() {
                    // Some people sort their keys into folders. Folders behind links are left alone.
                    if entry.file_type().is_ok_and(|t| t.is_dir()) {
                        if depth < 4 {
                            open.push((entry.path(), depth + 1));
                        }
                    } else if entry.path().is_file() {
                        paths.push(entry.path());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => c.note(&folder, &machine::reason(&e)),
        }
    }
    paths.sort();
    let mut elsewhere = Vec::new();
    for path in paths {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        if name.ends_with(".pub") || name.starts_with("authorized_keys") || name == "environment" {
            continue;
        }
        if name.starts_with("known_hosts") {
            if let Some(text) = c.read(&path) {
                known_hosts(c, &text);
            }
        } else if name == "config" || path.extension().is_some_and(|e| e == "conf") {
            if let Some(text) = c.read(&path) {
                for line in text.lines() {
                    let mut words = line.split_whitespace();
                    let word = words.next().unwrap_or_default();
                    if word.eq_ignore_ascii_case("hostname") {
                        c.learned.servers.extend(words.map(machine::clean));
                    } else if word.eq_ignore_ascii_case("identityfile") {
                        // A name with spaces stands in quotes.
                        let path = unquote(line.trim()[word.len()..].trim()).to_string();
                        if !path.contains('%') && !path.ends_with(".pub") {
                            elsewhere.push(m.untilde(&path));
                        }
                    }
                }
            }
        } else {
            key_file(c, &path, true);
        }
    }
    for path in elsewhere.iter().filter(|p| p.is_absolute()) {
        key_file(c, path, true);
    }
}

fn known_hosts(c: &mut Collector, text: &str) {
    for line in text.lines() {
        let line = line.trim();
        // `|1|` is a hashed name, which tells a thief nothing without guessing.
        if line.is_empty() || line.starts_with(['#', '|', '@']) {
            continue;
        }
        for host in line.split_whitespace().next().unwrap_or_default().split(',') {
            let host = host.strip_prefix('[').and_then(|h| h.split(']').next()).unwrap_or(host);
            c.learned.servers.insert(machine::clean(host));
        }
    }
}

/// A file that may be a private key. In `~/.ssh` every one is a key for servers.
pub fn key_file(c: &mut Collector, path: &Path, is_ssh_folder: bool) {
    let Some(text) = c.read(path) else { return };
    let Some(key) = keyfile::read(&text) else {
        c.add_by_shape(path, &text, &[]);
        return;
    };
    if key.is_hardware {
        c.left_out.hardware += 1;
        return;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // The words behind the public key usually say who and where.
    let comment = match machine::read(&path.with_file_name(format!("{name}.pub"))) {
        machine::Read::Text(t) => t.split_whitespace().skip(2).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    };
    let about = if comment.is_empty() { key.label } else { format!("{comment}, {}", key.label) };
    let service = if key.is_ssh || is_ssh_folder { "ssh" } else { "key-file" };
    c.add(path, Found { secret: Some(Secret::new(&key.identity)), ..Found::unseen(service, format!("{name} ({about})"), key.guard) });
}

fn gnupg(c: &mut Collector) {
    let m = c.machine;
    let base = m.var_path("GNUPGHOME").unwrap_or_else(|| if m.os == Os::Windows { m.roaming("gnupg") } else { m.at_home(".gnupg") });
    for path in listing(c, &base.join("private-keys-v1.d"), "key") {
        let Some(text) = c.read(&path) else { continue };
        let guard = if text.contains("protected-private-key") {
            Guard::Passphrase
        } else if text.contains("shadowed-private-key") {
            c.left_out.hardware += 1;
            continue;
        } else if text.contains("private-key") {
            Guard::Plain
        } else {
            c.note(&path, "its format was not understood");
            continue;
        };
        let name = path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let short: String = name.chars().take(16).collect();
        c.add(
            &path,
            Found {
                secret: Some(Secret::new(&format!("keygrip {name}"))), ..Found::unseen("signing", format!("keygrip {short}…"), guard)
            },
        );
    }
    for path in [m.app("sops/age/keys.txt"), m.config("sops/age/keys.txt"), m.config("age/keys.txt")] {
        if let Some(text) = c.read(&path) {
            c.add_by_shape(&path, &text, &[]);
        }
    }
}

// ---- Databases, shells and the rest

fn databases(c: &mut Collector) {
    let m = c.machine;
    let pgpass = m
        .var_path("PGPASSFILE")
        .unwrap_or_else(|| if m.os == Os::Windows { m.roaming("postgresql/pgpass.conf") } else { m.at_home(".pgpass") });
    file(c, &pgpass, |text, c| {
        let mut out = Vec::new();
        for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.starts_with('#')) {
            // host:port:database:user:password, where \: is a colon
            let parts: Vec<String> = line.replace("\\:", "\u{1}").splitn(5, ':').map(|p| p.replace('\u{1}', ":")).collect();
            if let [host, _, _, user, password] = parts.as_slice() {
                if is_local(host) {
                    c.left_out.local += 1;
                } else {
                    out.push(Found::new("database", format!("{user} at {host}"), password).line(n as u32 + 1));
                }
            }
        }
        Some(out)
    });
    file(c, &m.at_home(".my.cnf"), |text, c| {
        let list = ini(text);
        let mut out = Vec::new();
        for (section, _, value, line) in list.iter().filter(|x| x.1 == "password") {
            let of = |key: &str| list.iter().find(|x| x.0 == *section && x.1 == key).map(|x| x.2.as_str());
            match of("host") {
                Some(host) if !is_local(host) => {
                    out.push(Found::new("database", format!("{} at {host}", of("user").unwrap_or("user")), value).line(*line))
                }
                _ => c.left_out.local += 1,
            }
        }
        Some(out)
    });
}

/// History is long and mostly harmless: only the last part, and only by shape.
const HISTORY: u64 = 32 * 1024 * 1024;

fn shells(c: &mut Collector) {
    let m = c.machine;
    let mut histories = vec![
        m.at_home(".bash_history"),
        m.at_home(".zsh_history"),
        m.at_home(".histfile"),
        m.data("fish/fish_history"),
        m.at_home(".python_history"),
        m.at_home(".node_repl_history"),
        m.at_home(".psql_history"),
        m.at_home(".mysql_history"),
        m.data("powershell/PSReadLine/ConsoleHost_history.txt"),
        m.roaming("Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"),
        m.roaming("Microsoft/Windows/PowerShell/PSReadLine/Visual Studio Code Host_history.txt"),
    ];
    histories.extend(m.var_path("HISTFILE"));
    for path in histories {
        if let Some(text) = c.take(&path, |p| machine::read_end(p, HISTORY)) {
            c.add_by_shape(&path, &text, &[]);
        }
    }
    let starts = [
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_aliases",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".envrc",
        ".config/fish/config.fish",
        ".config/powershell/Microsoft.PowerShell_profile.ps1",
        "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
        "Documents/PowerShell/profile.ps1",
        "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
        "Documents/WindowsPowerShell/profile.ps1",
        "OneDrive/Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
        "OneDrive/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
        ".ssh/environment",
    ];
    for path in starts.map(|p| m.at_home(p)) {
        if let Some(text) = c.read(&path) {
            names::assignments(c, &path, &text);
        }
    }
}

fn others(c: &mut Collector) {
    let m = c.machine;
    file(c, &m.config("stripe/config.toml"), |text, _| {
        let v = toml(text)?;
        let mut out = Vec::new();
        leaves(&v, &mut Vec::new(), &mut |names, value| {
            if names.last().is_some_and(|n| n.ends_with("_mode_api_key")) && !value.starts_with("pk_") && !value.contains('*') {
                out.push(Found::new("stripe", format!("stripe login ({})", names.join(", ")), value));
            }
        });
        Some(out)
    });
    file(c, &m.at_home(".sentryclirc"), |text, _| {
        Some(
            ini(text)
                .into_iter()
                .filter(|x| x.0 == "auth" && x.1 == "token")
                .map(|x| Found::new("sentry", "sentry-cli login", &x.2).line(x.3))
                .collect(),
        )
    });
    let filezilla = if m.os == Os::Windows { m.roaming("FileZilla") } else { m.config("filezilla") };
    for name in ["sitemanager.xml", "recentservers.xml", "filezilla.xml"] {
        file(c, &filezilla.join(name), |text, _| {
            let mut out = Vec::new();
            for (block, start) in between(text, "<Server>", "</Server>") {
                let of = |tag: &str| {
                    between(&block, &format!("<{tag}>"), &format!("</{tag}>")).first().map(|x| xml(x.0.trim())).unwrap_or_default()
                };
                let label = format!("{} at {}", of("User"), of("Host"));
                for (value, line) in between(&block, "<Pass encoding=\"base64\">", "</Pass>") {
                    let plain = STANDARD.decode(value.trim()).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or(value);
                    out.push(Found::new("ftp", label.clone(), &plain).line(start + line - 1));
                }
                if block.contains("encoding=\"crypt\"") {
                    out.push(Found::unseen("ftp", label, Guard::Passphrase));
                }
            }
            Some(out)
        });
    }
}

/// Whether browsers are there. Their files are not opened.
fn browsers(c: &mut Collector) {
    let m = c.machine;
    let list: &[(&str, [&str; 3])] = &[
        ("Chrome", [".config/google-chrome", "Library/Application Support/Google/Chrome", "AppData/Local/Google/Chrome/User Data"]),
        ("Chromium", [".config/chromium", "Library/Application Support/Chromium", "AppData/Local/Chromium/User Data"]),
        ("Brave", [".config/BraveSoftware", "Library/Application Support/BraveSoftware", "AppData/Local/BraveSoftware"]),
        ("Edge", [".config/microsoft-edge", "Library/Application Support/Microsoft Edge", "AppData/Local/Microsoft/Edge/User Data"]),
        ("Firefox", [".mozilla/firefox", "Library/Application Support/Firefox", "AppData/Roaming/Mozilla/Firefox"]),
        ("Vivaldi", [".config/vivaldi", "Library/Application Support/Vivaldi", "AppData/Local/Vivaldi"]),
        ("Opera", [".config/opera", "Library/Application Support/com.operasoftware.Opera", "AppData/Roaming/Opera Software"]),
    ];
    let which = match m.os {
        Os::Linux => 0,
        Os::Mac => 1,
        Os::Windows => 2,
    };
    c.learned.browsers = list.iter().filter(|(_, paths)| m.at_home(paths[which]).is_dir()).map(|(name, _)| name.to_string()).collect();
    if m.os == Os::Mac && m.at_home("Library/Safari").is_dir() {
        c.learned.browsers.push("Safari".into());
    }
}

/// A file that holds one key and nothing else.
fn whole_file(c: &mut Collector, path: &Path, service: &'static str, label: &str) {
    if let Some(text) = c.read(path)
        && !text.trim().is_empty()
    {
        c.add(path, Found::new(service, label, &text));
    }
}

/// The files with this ending in a folder, in order. A folder that cannot be read is noted.
fn listing(c: &mut Collector, folder: &Path, extension: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match std::fs::read_dir(folder) {
        Ok(list) => list.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == extension)).collect(),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => Vec::new(),
        Err(e) => {
            c.note(folder, &machine::reason(&e));
            Vec::new()
        }
    };
    out.sort();
    out
}

/// `2026-12-25T10:00:00Z`, also with the `UTC` that older AWS tools wrote.
fn seconds(text: &str) -> Option<i64> {
    text.replace("UTC", "Z").parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

/// The lines of a compose file or another YAML that name a password outright.
pub fn loose_yaml(c: &mut Collector, path: &Path, text: &str) {
    let known: Vec<Secret> = Vec::new();
    for (name, value, line) in
        formats::assignments(&text.lines().map(|l| l.trim_start().trim_start_matches("- ")).collect::<Vec<_>>().join("\n"))
    {
        if let Some(found) = names::judge(c, &name, &value) {
            c.add(path, found.line(line));
        }
    }
    c.add_by_shape(path, text, &known);
}
