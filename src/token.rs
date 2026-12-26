//! Recognises keys by their shape, in any text.

use crate::secret::Secret;
use aho_corasick::AhoCorasick;
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

/// A key seen in a text: which service, and what to call it.
#[derive(Clone, Debug)]
pub struct Hit {
    pub service: &'static str,
    pub label: String,
    pub secret: Secret,
    pub line: u32,
}

struct Shape {
    service: &'static str,
    label: &'static str,
    /// Matches at the start of a text only.
    regex: Regex,
}

/// Service, name, how it begins, and the whole shape. The few that do not begin with fixed
/// letters are looked for by what is in the middle: see `candidates`.
const SHAPES: &[(&str, &str, &[&str], &str)] = &[
    ("github", "classic token", &["ghp_"], r"ghp_[A-Za-z0-9]{36,255}"),
    ("github", "fine-grained token", &["github_pat_"], r"github_pat_[A-Za-z0-9_]{60,255}"),
    ("github", "login of a program (OAuth)", &["gho_"], r"gho_[A-Za-z0-9]{36,255}"),
    ("github", "app token", &["ghu_", "ghs_"], r"gh[us]_[A-Za-z0-9_.\-]{36,2000}"),
    ("github", "app refresh token", &["ghr_"], r"ghr_[A-Za-z0-9]{36,255}"),
    (
        "gitlab",
        "access token",
        &["glpat-", "glptt-", "glrt-", "gldt-", "glft-", "glsoat-", "glagent-"],
        r"gl(?:pat|ptt|rt|dt|ft|soat|agent)-[A-Za-z0-9_.\-]{20,300}",
    ),
    ("npm", "access token", &["npm_"], r"npm_[A-Za-z0-9]{36,255}"),
    ("pypi", "API token", &["pypi-AgE"], r"pypi-AgE[A-Za-z0-9_\-]{50,2000}"),
    ("crates", "API token", &["cio"], r"cio[A-Za-z0-9]{32}"),
    ("rubygems", "API key", &["rubygems_"], r"rubygems_[a-f0-9]{48}"),
    ("nuget", "API key", &["oy2"], r"oy2[a-z0-9]{43}"),
    ("docker", "Docker Hub token", &["dckr_pat_", "dckr_oat_"], r"dckr_[po]at_[A-Za-z0-9_\-]{20,200}"),
    ("atlassian", "API token", &["ATATT3"], r"ATATT3[A-Za-z0-9_=\-]{100,400}"),
    ("google-login", "access token", &["ya29."], r"ya29\.[A-Za-z0-9_\-.]{30,2000}"),
    ("google-login", "OAuth client secret", &["GOCSPX-"], r"GOCSPX-[A-Za-z0-9_\-]{20,60}"),
    ("google-api", "API key", &["AIza"], r"AIza[A-Za-z0-9_\-]{35}"),
    ("cloudflare", "API token", &["cfut_", "cfat_", "cfk_", "cfoat_"], r"cf(?:ut|at|k|oat)_[A-Za-z0-9_\-]{40,200}"),
    ("vault", "token", &["hvs.", "hvb.", "hvr."], r"hv[sbr]\.[A-Za-z0-9_\-]{24,2000}"),
    ("terraform", "token", &[], r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{60,200}"),
    ("pulumi", "access token", &["pul-"], r"pul-[a-f0-9]{40}"),
    ("digitalocean", "API token", &["doo_v1_", "dop_v1_", "dor_v1_"], r"do[opr]_v1_[a-f0-9]{64}"),
    ("vercel", "token", &["vcp_", "vca_", "vcr_"], r"vc[par]_[A-Za-z0-9_\-]{24,200}"),
    ("netlify", "access token", &["nfp_"], r"nfp_[A-Za-z0-9]{36,60}"),
    ("fly", "token", &["fm1_", "fm1a_", "fm1b_", "fm1r_", "fm2_", "fm2a_", "fm2b_", "fm2r_"], r"fm[12][abr]?_[A-Za-z0-9+/=_\-]{60,4000}"),
    ("heroku", "API key", &["HRKU-"], r"HRKU-[A-Za-z0-9_\-]{36,100}"),
    ("supabase", "access token", &["sbp_"], r"sbp_[a-f0-9]{40}"),
    ("supabase", "project secret key", &["sb_secret_"], r"sb_secret_[A-Za-z0-9_\-]{20,100}"),
    ("stripe", "live secret key", &["sk_live_", "rk_live_"], r"[sr]k_live_[A-Za-z0-9]{20,250}"),
    ("stripe", "test key", &["sk_test_", "rk_test_"], r"[sr]k_test_[A-Za-z0-9]{20,250}"),
    ("stripe", "webhook secret", &["whsec_"], r"whsec_[A-Za-z0-9+/=]{24,100}"),
    ("anthropic", "API key", &["sk-ant-api"], r"sk-ant-api[0-9][0-9]-[A-Za-z0-9_\-]{80,200}"),
    ("anthropic", "admin key", &["sk-ant-admin"], r"sk-ant-admin[0-9][0-9]-[A-Za-z0-9_\-]{80,200}"),
    ("anthropic", "Claude login", &["sk-ant-o"], r"sk-ant-o[ar]t[0-9][0-9]-[A-Za-z0-9_\-]{80,200}"),
    ("other", "OpenRouter key", &["sk-or-v1-"], r"sk-or-v1-[a-f0-9]{64}"),
    ("openai", "API key", &["sk-proj-", "sk-svcacct-", "sk-admin-"], r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,300}"),
    ("openai", "API key", &["sk-"], r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    ("huggingface", "access token", &["hf_"], r"hf_[A-Za-z0-9]{34,60}"),
    ("slack", "token", &["xox"], r"xox[abeoprs]-[A-Za-z0-9.\-]{20,400}"),
    ("slack", "app token", &["xapp-"], r"xapp-[0-9]-[A-Za-z0-9\-]{20,300}"),
    (
        "slack",
        "webhook address",
        &["https://hooks.slack.com/"],
        r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{20,200}",
    ),
    (
        "discord",
        "webhook address",
        &["https://discord", "https://ptb.discord", "https://canary.discord"],
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,100}",
    ),
    ("discord", "bot token", &[], r"[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,45}"),
    ("telegram", "bot token", &[], r"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}"),
    ("sendgrid", "API key", &["SG."], r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    ("sentry", "token", &["sntrys_", "sntryu_", "sntrym_"], r"sntry[sum]_[A-Za-z0-9_=+/\-]{40,400}"),
    ("age", "secret key", &["AGE-SECRET-KEY-"], r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{58,200}"),
    ("other", "Linear key", &["lin_api_", "lin_oauth_"], r"lin_(?:api|oauth)_[A-Za-z0-9]{32,80}"),
    ("other", "Figma token", &["figd_"], r"figd_[A-Za-z0-9_\-]{36,80}"),
    ("other", "Notion token", &["ntn_"], r"ntn_[A-Za-z0-9]{40,60}"),
    ("other", "Postman key", &["PMAK-"], r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}"),
    ("other", "Shopify token", &["shpat_", "shpca_", "shppa_", "shpss_"], r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"),
    ("other", "New Relic key", &["NRAK-"], r"NRAK-[A-Z0-9]{27}"),
    ("other", "Groq key", &["gsk_"], r"gsk_[A-Za-z0-9]{48,60}"),
    ("other", "xAI key", &["xai-"], r"xai-[A-Za-z0-9]{70,100}"),
    ("other", "Replicate token", &["r8_"], r"r8_[A-Za-z0-9]{37}"),
    ("other", "Perplexity key", &["pplx-"], r"pplx-[A-Za-z0-9]{40,64}"),
    ("other", "Grafana token", &["glsa_", "glc_"], r"gl(?:sa|c)_[A-Za-z0-9_=+/]{32,400}"),
    (
        "other",
        "Doppler token",
        &["dp.pt.", "dp.st.", "dp.ct.", "dp.sa.", "dp.scim.", "dp.audit."],
        r"dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9_.\-]{40,80}",
    ),
    ("other", "PlanetScale token", &["pscale_tkn_", "pscale_pw_", "pscale_oauth_"], r"pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.\-]{32,70}"),
    ("other", "Tailscale key", &["tskey-"], r"tskey-(?:api|auth|client|scim|webhook)-[A-Za-z0-9]{8,30}-[A-Za-z0-9]{16,60}"),
];

static ALL: LazyLock<Vec<Shape>> = LazyLock::new(|| {
    SHAPES
        .iter()
        .map(|&(service, label, _, shape)| Shape {
            service,
            label,
            regex: Regex::new(&format!("^(?:{shape})")).expect("a shape in the list is not a valid pattern"),
        })
        .collect()
});

/// Finds every beginning in one pass, which is many times faster than trying each shape:
/// logs can be gigabytes.
struct Finder {
    words: AhoCorasick,
    /// The shape that each word begins.
    shapes: Vec<Middle>,
}

#[derive(Clone, Copy)]
enum Middle {
    Begins(usize),
    /// `://`: go back over the scheme.
    Url,
    /// `:AA`: go back over the digits.
    Telegram(usize),
    /// `.atlasv1.`: go back 14 letters.
    Terraform(usize),
}

static FINDER: LazyLock<Finder> = LazyLock::new(|| {
    let (mut words, mut shapes) = (Vec::new(), Vec::new());
    for (i, (service, label, starts, _)) in SHAPES.iter().enumerate() {
        for start in *starts {
            words.push(*start);
            shapes.push(Middle::Begins(i));
        }
        match (*service, *label) {
            ("telegram", _) => {
                words.push(":AA");
                shapes.push(Middle::Telegram(i));
            }
            ("terraform", _) => {
                words.push(".atlasv1.");
                shapes.push(Middle::Terraform(i));
            }
            _ => {}
        }
    }
    words.push("://");
    shapes.push(Middle::Url);
    Finder { words: AhoCorasick::new(words).expect("the words are valid"), shapes }
});

/// Where a shape may start: position and shape, or no shape for an address.
fn candidates(text: &str) -> Vec<(usize, Option<usize>)> {
    let bytes = text.as_bytes();
    let back = |from: usize, most: usize, is_part: fn(u8) -> bool| {
        let least = from.saturating_sub(most);
        (least..from).rev().take_while(|i| is_part(bytes[*i])).last().unwrap_or(from)
    };
    let mut out = Vec::new();
    for m in FINDER.words.find_overlapping_iter(text) {
        out.push(match FINDER.shapes[m.pattern().as_usize()] {
            Middle::Begins(shape) => (m.start(), Some(shape)),
            Middle::Url => (back(m.start(), 31, |b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')), None),
            Middle::Telegram(shape) => (back(m.start(), 11, |b| b.is_ascii_digit()), Some(shape)),
            Middle::Terraform(shape) => (back(m.start(), 14, |b| b.is_ascii_alphanumeric()), Some(shape)),
        });
    }
    // Discord's bot tokens have nothing fixed but their dots: 24 to 28 letters, 6, 27 or more.
    let discord = SHAPES.iter().position(|s| s.1 == "bot token" && s.0 == "discord").expect("it is in the list");
    let is_part = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    for i in memchr::memchr_iter(b'.', bytes) {
        if bytes.get(i + 7) == Some(&b'.') && bytes[i + 1..i + 7].iter().all(|b| is_part(*b)) {
            let start = back(i, 28, is_part);
            if i - start >= 24 && matches!(bytes[start], b'M' | b'N' | b'O') {
                out.push((start, Some(discord)));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// `scheme://user:password@host`
static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([a-zA-Z][a-zA-Z0-9+.\-]{1,30})://([^\s:/@"'<>]{0,200}):([^\s/@"'<>]{1,500})@([^\s/"'<>?#,;)]{1,253})"#).unwrap()
});

fn is_word(byte: Option<&u8>) -> bool {
    byte.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// The service whose key this whole value is.
pub fn whole(value: &str) -> Option<(&'static str, &'static str)> {
    ALL.iter().find(|s| s.regex.find(value).is_some_and(|m| m.end() == value.len())).map(|s| (s.service, s.label))
}

/// Every key in a text, with its line. Each value is reported once.
pub fn find_all(text: &str) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();
    let mut seen = HashSet::new();
    let mut lines = LineCounter::new(text);
    let bytes = text.as_bytes();
    let mut add = |service, label: String, value: &str, at: usize| {
        let secret = Secret::new(value);
        if !looks_made_up(value) && seen.insert(secret.clone()) {
            hits.push(Hit { service, label, secret, line: lines.at(at) });
        }
    };
    // Where the last key ended: what begins inside it is a part of it.
    let mut taken = 0;
    for (start, shape) in candidates(text) {
        if start < taken {
            continue;
        }
        // "\n" written as two characters in front of a key is an edge too.
        let is_escape = start >= 2 && bytes[start - 2] == b'\\' && matches!(bytes[start - 1], b'n' | b't' | b'r');
        if is_word(start.checked_sub(1).and_then(|i| bytes.get(i))) && !is_escape {
            continue;
        }
        let rest = &text[start..];
        let Some(shape) = shape.map(|i| &ALL[i]) else {
            if let Some(c) = URL.captures(rest) {
                let (scheme, user, password, host) = (&c[1], &c[2], &c[3], &c[4]);
                if !is_placeholder(password) && !is_local(host) && whole(password).is_none() {
                    let label = if user.is_empty() { host.to_string() } else { format!("{user} at {host}") };
                    add(service_of_url(scheme, host), label, &unescape(password), start);
                }
            }
            continue;
        };
        let Some(m) = shape.regex.find(rest) else { continue };
        if is_word(rest.as_bytes().get(m.end())) {
            continue;
        }
        // A greedy pattern takes a full stop or dash that ends the sentence.
        let value = m.as_str().trim_end_matches(['.', '-']);
        if shape.regex.find(value).is_some_and(|m| m.end() == value.len()) {
            add(shape.service, shape.label.to_string(), value, start);
            taken = start + value.len();
        }
    }
    hits
}

pub fn service_of_url(scheme: &str, host: &str) -> &'static str {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" | "git" | "ssh" => service_of_host(host).unwrap_or("project"),
        "ftp" | "ftps" | "sftp" => "ftp",
        s if s.starts_with("postgres")
            || s.starts_with("mysql")
            || s.starts_with("mariadb")
            || s.starts_with("mongodb")
            || s.starts_with("redis")
            || s.starts_with("valkey")
            || s.starts_with("mssql")
            || s.starts_with("sqlserver")
            || s.starts_with("clickhouse")
            || s.starts_with("cockroach")
            || s.starts_with("jdbc") =>
        {
            "database"
        }
        _ => "project",
    }
}

/// The service that a host name belongs to.
pub fn service_of_host(host: &str) -> Option<&'static str> {
    let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h).to_ascii_lowercase();
    let is = |domain: &str| host == domain || host.strip_suffix(domain).is_some_and(|rest| rest.ends_with('.'));
    let table = [
        ("github.com", "github"),
        ("ghcr.io", "github"),
        ("gitlab.com", "gitlab"),
        ("bitbucket.org", "atlassian"),
        ("atlassian.net", "atlassian"),
        ("npmjs.org", "npm"),
        ("npmjs.com", "npm"),
        ("pypi.org", "pypi"),
        ("rubygems.org", "rubygems"),
        ("nuget.org", "nuget"),
        ("docker.io", "docker"),
        ("docker.com", "docker"),
        ("heroku.com", "heroku"),
        ("app.terraform.io", "terraform"),
        ("huggingface.co", "huggingface"),
        ("sentry.io", "sentry"),
    ];
    table.iter().find(|(domain, _)| is(domain)).map(|(_, service)| *service)
}

/// A server on this computer or inside a container: its password opens nothing from outside.
pub fn is_local(host: &str) -> bool {
    let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    host.is_empty()
        || host.starts_with("127.")
        || host == "::1"
        || host == "0.0.0.0"
        || host.ends_with(".localhost")
        || host.ends_with(".internal") && host.starts_with("host.docker")
        || host == "example.com"
        || host.ends_with(".example.com")
        || host.ends_with(".example")
        || !host.contains(['.', ':', '%', '$', '{'])
}

/// Text that stands where a key should go, not a key.
pub fn is_placeholder(value: &str) -> bool {
    let v = value.trim();
    let low = v.to_ascii_lowercase();
    const WORDS: [&str; 24] = [
        "password",
        "passwd",
        "pass",
        "secret",
        "token",
        "none",
        "null",
        "nil",
        "true",
        "false",
        "test",
        "testing",
        "root",
        "admin",
        "user",
        "postgres",
        "mysql",
        "redis",
        "default",
        "undefined",
        "development",
        "production",
        "local",
        "empty",
    ];
    const PARTS: [&str; 16] = [
        "changeme",
        "change_me",
        "change-me",
        "change_this",
        "changethis",
        "your_",
        "your-",
        "yourkey",
        "yourtoken",
        "placeholder",
        "xxxx",
        "example",
        "replace",
        "insert_",
        "dummy",
        "redacted",
    ];
    v.len() < 4
        || v.contains("${")
        || v.contains("$(")
        || v.contains("{{")
        || v.starts_with('<') && v.ends_with('>')
        || v.starts_with('[') && v.ends_with(']')
        || v.starts_with('%') && v.ends_with('%')
        || v.starts_with('$')
        || v.starts_with("op://")
        || v.starts_with("vault:")
        || v.starts_with("encrypted:")
        || WORDS.contains(&low.as_str())
        || PARTS.iter().any(|p| low.contains(p))
        || is_flat(v)
}

/// `aaaaaaaa`, `********`, `...`
fn is_flat(v: &str) -> bool {
    let first = v.chars().next();
    v.chars().all(|c| Some(c) == first)
}

/// Keys from documentation: `ghp_xxxxxxxx`, `AIzaSyEXAMPLE...`, `npm_0000`.
/// Real ones are random, so a long run of one character or the word itself gives them away.
fn looks_made_up(value: &str) -> bool {
    let low = value.to_ascii_lowercase();
    if ["example", "xxxxx", "your_", "placeholder", "redacted", "abcdefghij", "1234567890", "deadbeefdeadbeef"]
        .iter()
        .any(|w| low.contains(w))
    {
        return true;
    }
    let mut run = 1;
    let bytes = value.as_bytes();
    for i in 1..bytes.len() {
        run = if bytes[i] == bytes[i - 1] { run + 1 } else { 1 };
        if run >= 7 {
            return true;
        }
    }
    false
}

/// `%40` and the like, as they are written in addresses.
pub fn unescape(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |x: u8| (x as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(hi), Some(lo)) = (b.get(i + 1).and_then(|x| hex(*x)), b.get(i + 2).and_then(|x| hex(*x)))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// Turns rising positions into line numbers in one pass.
struct LineCounter<'a> {
    text: &'a [u8],
    at: usize,
    line: u32,
}

impl<'a> LineCounter<'a> {
    fn new(text: &'a str) -> Self {
        Self { text: text.as_bytes(), at: 0, line: 1 }
    }

    fn at(&mut self, position: usize) -> u32 {
        if position < self.at {
            (self.at, self.line) = (0, 1);
        }
        self.line += self.text[self.at..position].iter().filter(|b| **b == b'\n').count() as u32;
        self.at = position;
        self.line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made here, so that no key-like text stands in this file.
    fn make(prefix: &str, length: usize) -> String {
        let letters = b"q7Rz2KdW9mXc4TbN8vLs3HfY6pGj5AeU";
        prefix.chars().chain((0..length).map(|i| letters[(i * 7 + i / 5) % 32] as char)).collect()
    }

    #[test]
    fn finds_keys_with_their_line() {
        let (a, b) = (make("ghp_", 36), make("npm_", 36));
        let text = format!("one\ntoken={a}\n\n\"{b}\", and again {a}.");
        let hits = find_all(&text);
        let got: Vec<_> = hits.iter().map(|h| (h.service, h.line, h.secret.expose().to_string())).collect();
        assert_eq!(got, [("github", 2, a), ("npm", 4, b)]);
    }

    #[test]
    fn does_not_cut_a_key_out_of_a_longer_word() {
        for text in [format!("x{}", make("ghp_", 36)), format!("{}_", make("cio", 32)), "scio is a word".to_string()] {
            assert!(find_all(&text).is_empty(), "{text}");
        }
        assert_eq!(find_all(&format!("a\\n{}\\n", make("ghp_", 36))).len(), 1);
    }

    #[test]
    fn leaves_out_keys_from_documentation() {
        for text in [
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_string(),
            format!("npm_{}", "0".repeat(36)),
            format!("AIza{}", "EXAMPLE".repeat(5)),
        ] {
            assert!(find_all(&text).is_empty(), "{text}");
        }
    }

    #[test]
    fn reads_passwords_in_addresses() {
        let hits = find_all(
            "DB=postgres://app:s3cr%40t9@db.shop.net:5432/x\nhttps://bob:h0rse-9@git.shop.net/x.git\nmysql://root:x9x9x9@localhost/x",
        );
        let got: Vec<_> = hits.iter().map(|h| (h.service, h.label.as_str(), h.secret.expose(), h.line)).collect();
        assert_eq!(got, [("database", "app at db.shop.net:5432", "s3cr@t9", 1), ("project", "bob at git.shop.net", "h0rse-9", 2)]);
    }

    #[test]
    fn knows_placeholders() {
        for v in [
            "",
            "changeme",
            "${TOKEN}",
            "<your key>",
            "op://Private/x/y",
            "your_api_key_here",
            "********",
            "Password",
            "$TOKEN",
            "[secret]",
        ] {
            assert!(is_placeholder(v), "{v}");
        }
        for v in ["hunter22", "Tr0ub4dor&3", "a1b2c3d4"] {
            assert!(!is_placeholder(v), "{v}");
        }
    }

    #[test]
    fn hosts_are_matched_as_whole_names() {
        assert_eq!(service_of_host("api.github.com:443"), Some("github"));
        assert_eq!(service_of_host("notgithub.com"), None);
        assert!(is_local("db:5432") && is_local("127.0.0.1") && !is_local("db.shop.net"));
    }

    /// A text that fits a pattern, with letters that look random.
    fn sample(hir: &regex_syntax::hir::Hir, seed: &mut u64, choice: usize) -> String {
        use regex_syntax::hir::{Class, HirKind};
        match hir.kind() {
            HirKind::Literal(l) => String::from_utf8(l.0.to_vec()).unwrap(),
            HirKind::Concat(parts) => parts.iter().map(|h| sample(h, seed, choice)).collect(),
            HirKind::Alternation(parts) => sample(&parts[choice % parts.len()], seed, choice),
            HirKind::Capture(c) => sample(&c.sub, seed, choice),
            HirKind::Repetition(r) => (0..r.min.max(u32::from(choice % 2 == 1)) as usize).map(|_| sample(&r.sub, seed, choice)).collect(),
            HirKind::Class(Class::Unicode(class)) => {
                let all: Vec<char> = class.ranges().iter().flat_map(|r| r.start()..=r.end()).collect();
                *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                all[(*seed >> 33) as usize % all.len()].to_string()
            }
            HirKind::Empty => String::new(),
            other => panic!("a kind of pattern this test does not know: {other:?}"),
        }
    }

    #[test]
    fn a_key_of_every_shape_is_found_under_its_name() {
        let mut seed = 5;
        for (service, label, _, shape) in SHAPES {
            let hir = regex_syntax::parse(shape).unwrap();
            for choice in 0..24 {
                let value = sample(&hir, &mut seed, choice);
                // A dash or dot at the end is taken for the end of a sentence.
                if value.ends_with(['.', '-']) || looks_made_up(&value) {
                    continue;
                }
                let hits = find_all(&format!("key: \"{value}\"\n"));
                let got: Vec<_> = hits.iter().map(|h| (h.service, h.label.as_str(), h.secret.expose())).collect();
                assert_eq!(got, [(*service, *label, value.as_str())]);
                assert_eq!(whole(&value), Some((*service, *label)));
            }
        }
    }

    #[test]
    fn finds_keys_without_a_fixed_beginning() {
        let discord = format!("{}.{}.{}", make("M", 25), make("", 6), make("", 38));
        let telegram = format!("739105826:{}", make("AA", 33));
        let terraform = format!("{}.atlasv1.{}", make("", 14), make("", 66));
        for (service, value) in [("discord", &discord), ("telegram", &telegram), ("terraform", &terraform)] {
            for text in [value.clone(), format!("bot = \"{value}\"\n"), format!("x\n{value}")] {
                let hits = find_all(&text);
                assert_eq!(hits.iter().map(|h| (h.service, h.secret.expose())).collect::<Vec<_>>(), [(service, value.as_str())], "{text}");
            }
        }
    }

    #[test]
    fn odd_text_does_no_harm() {
        for text in
            ["", ".", "://", ":AA", ".atlasv1.", "é://ü:ñ@ö", "日本.atlasv1.日本", "ghp_é", "............................", "M.123456.é"]
        {
            assert!(find_all(text).len() <= 1, "{text}");
        }
    }

    #[test]
    fn every_shape_names_a_known_service() {
        for (service, _, _, _) in SHAPES {
            assert!(crate::service::is_known(service), "{service}");
        }
    }
}
