//! Made-up home folders with a made-up key in every place that burnlist knows.
//! Keys are put together here, so that no text in this repository looks like a real one.
#![allow(dead_code)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use burnlist::look::{Look, Scope, look};
use burnlist::machine::{Machine, Os, join};
use burnlist::walk::Progress;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use tempfile::TempDir;

/// 2026-12-25 12:00 UTC
pub const NOW: i64 = 1_798_200_000;

pub struct Home {
    pub dir: TempDir,
    pub os: Os,
    pub vars: BTreeMap<String, String>,
    /// Every secret that was planted.
    pub planted: std::cell::RefCell<Vec<String>>,
    /// Service and a part of the label that must be found.
    pub wanted: std::cell::RefCell<Vec<(String, String)>>,
    seed: Cell<u64>,
}

impl Home {
    pub fn new(os: Os) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            os,
            vars: BTreeMap::new(),
            planted: Default::default(),
            wanted: Default::default(),
            seed: Cell::new(7),
        }
    }

    pub fn path(&self, path: &str) -> PathBuf {
        join(self.dir.path(), path)
    }

    pub fn write(&self, path: &str, text: &str) {
        let path = self.path(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn random(&self, letters: &[u8], length: usize) -> String {
        (0..length)
            .map(|_| {
                // splitmix64
                let s = self.seed.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
                self.seed.set(s);
                let mut z = (s ^ (s >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                letters[((z ^ (z >> 31)) % letters.len() as u64) as usize] as char
            })
            .collect()
    }

    pub fn key(&self, prefix: &str, length: usize) -> String {
        self.plant(prefix.to_string() + &self.random(b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", length))
    }

    pub fn hex(&self, prefix: &str, length: usize) -> String {
        self.plant(prefix.to_string() + &self.random(b"0123456789abcdef", length))
    }

    pub fn plant(&self, value: String) -> String {
        self.planted.borrow_mut().push(value.clone());
        value
    }

    pub fn want(&self, service: &str, label: &str) {
        self.wanted.borrow_mut().push((service.into(), label.into()));
    }

    pub fn machine(&self) -> Machine {
        Machine { os: self.os, home: self.dir.path().to_path_buf(), vars: self.vars.clone(), now: NOW }
    }

    pub fn look(&self) -> Look {
        self.look_with(&Scope::default())
    }

    pub fn look_with(&self, scope: &Scope) -> Look {
        look(&self.machine(), scope, &Progress::default())
    }

    /// A folder for settings of programs that follow each system's custom.
    pub fn app(&self) -> &'static str {
        match self.os {
            Os::Linux => ".config",
            Os::Mac => "Library/Application Support",
            Os::Windows => "AppData/Roaming",
        }
    }
}

pub fn field(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes(), bytes].concat()
}

/// An OpenSSH private key file, with or without a passphrase.
pub fn ssh_key(home: &Home, cipher: &str, kind: &str) -> String {
    let secret = home.key("", 64);
    let public = [field(kind.as_bytes()), field(home.random(b"abcdefgh", 32).as_bytes())].concat();
    let all = [
        b"openssh-key-v1\0".to_vec(),
        field(cipher.as_bytes()),
        field(b"none"),
        field(b""),
        1u32.to_be_bytes().to_vec(),
        field(&public),
        field(secret.as_bytes()),
    ]
    .concat();
    let body = STANDARD.encode(all);
    home.plant(body.clone());
    format!("-----BEGIN OPENSSH PRIVATE {}\n{body}\n-----END OPENSSH PRIVATE KEY-----\n", "KEY-----")
}

pub fn pem(home: &Home, kind: &str) -> String {
    let body = home.key("MII", 200);
    format!("-----BEGIN {kind} {}\n{}\n{}\n-----END {kind} KEY-----\n", "KEY-----", &body[..64], &body[64..])
}

/// One key in every known place.
pub fn full(os: Os) -> Home {
    let h = Home::new(os);
    let b64 = |text: &str| h.plant(STANDARD.encode(text));
    let app = h.app();

    h.write(".git-credentials", &format!("https://bob:{}@github.com\nhttps://bob:{}@git.shop.net\n", h.key("ghp_", 36), h.key("pw", 20)));
    h.want("github", "bob at github.com");
    h.want("git", "bob at git.shop.net");
    h.write(".gitconfig", "[user]\n\temail = bob@shop.net\n[credential]\n\thelper = osxkeychain\n");
    h.want("git", "git logins kept by osxkeychain");
    h.write(
        ".netrc",
        &format!(
            "machine api.heroku.com\n  login bob@shop.net\n  password {}\nmachine files.shop.net login bob password {}\n",
            h.key("HRKU-", 40),
            h.key("n", 20)
        ),
    );
    h.want("heroku", "bob@shop.net at api.heroku.com");
    h.want("other", "bob at files.shop.net");
    let gh = if os == Os::Windows { "AppData/Roaming/GitHub CLI/hosts.yml" } else { ".config/gh/hosts.yml" };
    h.write(gh, &format!("github.com:\n    users:\n        alice:\n            oauth_token: {}\n    git_protocol: https\n    user: alice\nghe.shop.net:\n    user: carol\n", h.key("gho_", 36)));
    h.want("github", "gh, alice at github.com");
    h.want("git", "gh, carol at ghe.shop.net");
    h.write(".config/glab-cli/config.yml", &format!("hosts:\n    gitlab.com:\n        token: {}\n", h.key("glpat-", 20)));
    h.want("gitlab", "glab, gitlab.com");

    h.write(
        ".npmrc",
        &format!(
            "//registry.npmjs.org/:_authToken={}\n//npm.shop.net/:_password={}\n//npm.b.net/:_auth={}\n//npm.c.net/:_authToken=${{NPM_TOKEN}}\n",
            h.key("npm_", 36),
            b64(&h.key("p", 20)),
            b64(&format!("bob:{}", h.key("q", 20)))
        ),
    );
    h.want("npm", "login at registry.npmjs.org");
    h.want("packages", "login at npm.shop.net");
    h.want("packages", "login at npm.b.net");
    h.write(".yarnrc.yml", &format!("npmScopes:\n  shop:\n    npmAuthToken: \"{}\"\n", h.key("y", 40)));
    h.want("packages", "yarn, npm registry");
    h.write(
        ".pypirc",
        &format!("[pypi]\nusername = __token__\npassword = {}\n[shop]\npassword = {}\n", h.key("pypi-AgE", 120), h.key("s", 30)),
    );
    h.want("pypi", "twine, pypi");
    h.want("packages", "twine, shop");
    h.write(
        ".cargo/credentials.toml",
        &format!("[registry]\ntoken = \"{}\"\n[registries.shop]\ntoken = \"{}\"\n", h.key("cio", 32), h.key("c", 30)),
    );
    h.want("crates", "cargo login");
    h.want("packages", "cargo, shop");
    h.write(".gem/credentials", &format!("---\n:rubygems_api_key: {}\n", h.hex("rubygems_", 48)));
    h.want("rubygems", "gem, rubygems_api_key");
    h.write(".bundle/config", &format!("---\nBUNDLE_GEMS__SHOP__NET: \"bob:{}\"\n", h.key("b", 24)));
    h.want("packages", "bundler, gems.shop.net");
    let nuget = if os == Os::Windows { "AppData/Roaming/NuGet/NuGet.Config" } else { ".nuget/NuGet/NuGet.Config" };
    h.write(
        nuget,
        &format!(
            "<configuration>\n<packageSourceCredentials><shop>\n<add key=\"Username\" value=\"bob\" />\n<add key=\"ClearTextPassword\" value=\"{}\" />\n</shop></packageSourceCredentials>\n<apikeys>\n<add key=\"https://nuget.shop.net/x\" value=\"{}\" />\n</apikeys></configuration>",
            h.key("k", 30),
            h.key("AQAAANCM", 60)
        ),
    );
    h.want("nuget", "password for a feed");
    h.want("packages", "API key for nuget.shop.net");
    let composer = if os == Os::Windows { "AppData/Roaming/Composer/auth.json" } else { ".config/composer/auth.json" };
    h.write(composer, &format!("{{\"github-oauth\":{{\"github.com\":\"{}\"}},\"http-basic\":{{\"repo.shop.net\":{{\"username\":\"bob\",\"password\":\"{}\"}}}}}}", h.key("ghp_", 36), h.key("m", 20)));
    h.want("github", "Composer, github.com");
    h.want("packages", "Composer, repo.shop.net");
    h.write(
        ".m2/settings.xml",
        &format!("<settings><servers>\n<server><id>shop</id>\n<password>{}</password></server></servers></settings>", h.key("mv", 20)),
    );
    h.want("packages", "Maven, shop");
    h.write(".gradle/gradle.properties", &format!("org.gradle.jvmargs=-Xmx2g\nshopPassword={}\n", h.key("gr", 20)));
    h.want("project", "shopPassword");
    h.write(
        ".docker/config.json",
        &format!(
            "{{\"credsStore\":\"desktop\",\"auths\":{{\"https://index.docker.io/v1/\":{{}},\"registry.shop.net\":{{\"auth\":\"{}\"}}}}}}",
            b64(&format!("bob:{}", h.key("dk", 20)))
        ),
    );
    h.want("docker", "login at index.docker.io");
    h.want("docker", "bob at registry.shop.net");

    h.write(
        ".aws/credentials",
        &format!("[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n", h.key("AKIA", 16).to_uppercase(), h.key("", 40)),
    );
    h.want("aws", "profile default, key AKIA…");
    h.write(
        ".aws/sso/cache/a.json",
        &format!(
            "{{\"startUrl\":\"https://shop.awsapps.com/start\",\"accessToken\":\"{}\",\"expiresAt\":\"2027-01-01T00:00:00Z\"}}",
            h.key("aoa", 60)
        ),
    );
    h.want("aws-sso", "sign-in at shop.awsapps.com");
    h.write(
        ".aws/sso/cache/old.json",
        &format!(
            "{{\"startUrl\":\"https://old.awsapps.com/start\",\"accessToken\":\"{}\",\"expiresAt\":\"2025-01-01T00:00:00UTC\"}}",
            h.key("aoa", 60)
        ),
    );
    h.write(
        ".aws/cli/cache/b.json",
        &format!(
            "{{\"Credentials\":{{\"SecretAccessKey\":\"{}\",\"SessionToken\":\"{}\",\"Expiration\":\"2026-12-26T00:00:00+00:00\"}}}}",
            h.key("", 40),
            h.key("Fwo", 100)
        ),
    );
    h.want("aws", "temporary role login");
    let gcloud = if os == Os::Windows { "AppData/Roaming/gcloud" } else { ".config/gcloud" };
    h.write(
        &format!("{gcloud}/application_default_credentials.json"),
        &format!(
            "{{\"type\":\"authorized_user\",\"client_id\":\"x\",\"client_secret\":\"{}\",\"refresh_token\":\"{}\"}}",
            h.key("d-", 20),
            h.key("1//0", 60)
        ),
    );
    h.want("gcloud", "application default login");
    h.write(&format!("{gcloud}/credentials.db"), "SQLite format 3");
    h.want("gcloud", "gcloud login");
    h.write(".azure/msal_token_cache.json", &format!("{{\"RefreshToken\":{{\"a\":{{\"secret\":\"{}\"}}}}}}", h.key("0.AX", 80)));
    h.want("azure", "az login");
    h.write(
        ".kube/config",
        &format!(
            "apiVersion: v1\nusers:\n- name: admin\n  user:\n    client-key-data: {}\n- name: ci\n  user:\n    token: {}\n",
            h.key("LS0t", 80),
            h.key("eyJ", 80)
        ),
    );
    h.want("kubernetes", "user admin");
    h.want("kubernetes", "user ci");
    let terraform =
        if os == Os::Windows { "AppData/Roaming/terraform.d/credentials.tfrc.json" } else { ".terraform.d/credentials.tfrc.json" };
    h.write(
        terraform,
        &format!("{{\"credentials\":{{\"app.terraform.io\":{{\"token\":\"{}.atlasv1.{}\"}}}}}}", h.key("", 14), h.key("", 64)),
    );
    h.want("terraform", "login at app.terraform.io");
    h.write(".pulumi/credentials.json", &format!("{{\"accessTokens\":{{\"https://api.pulumi.com\":\"{}\"}}}}", h.hex("pul-", 40)));
    h.want("pulumi", "login at api.pulumi.com");
    h.write(".vault-token", &h.key("hvs.", 60));
    h.want("vault", "vault login");

    let wrangler = match os {
        Os::Linux => ".config/.wrangler/config/default.toml",
        Os::Mac => "Library/Preferences/.wrangler/config/default.toml",
        Os::Windows => "AppData/Roaming/xdg.config/.wrangler/config/default.toml",
    };
    h.write(
        wrangler,
        &format!(
            "oauth_token = \"{}\"\nexpiration_time = \"2026-12-25T13:00:00.000Z\"\nrefresh_token = \"{}\"\n",
            h.key("w", 60),
            h.key("r", 60)
        ),
    );
    h.want("cloudflare", "wrangler login");
    h.write(".cloudflared/0a.json", &format!("{{\"AccountTag\":\"x\",\"TunnelSecret\":\"{}\"}}", h.key("", 44)));
    h.want("cloudflare", "key of a tunnel");
    h.write(
        &format!("{app}/doctl/config.yaml"),
        &format!("access-token: {}\nauth-contexts:\n  work: {}\n", h.hex("dop_v1_", 64), h.hex("dop_v1_", 64)),
    );
    h.want("digitalocean", "doctl login");
    h.want("digitalocean", "doctl, work");
    h.write(".fly/config.yml", &format!("access_token: {}\n", h.key("fm2_", 90)));
    h.want("fly", "fly login");
    let vercel = match os {
        Os::Linux => ".local/share/com.vercel.cli/auth.json",
        Os::Mac => "Library/Application Support/com.vercel.cli/auth.json",
        Os::Windows => "AppData/Roaming/com.vercel.cli/Data/auth.json",
    };
    h.write(vercel, &format!("{{\"token\":\"{}\"}}", h.key("", 24)));
    h.want("vercel", "vercel login");
    let netlify = match os {
        Os::Linux => ".config/netlify/config.json",
        Os::Mac => "Library/Preferences/netlify/config.json",
        Os::Windows => "AppData/Roaming/netlify/Config/config.json",
    };
    h.write(netlify, &format!("{{\"users\":{{\"1\":{{\"auth\":{{\"token\":\"{}\"}}}}}}}}", h.key("nfp_", 40)));
    h.want("netlify", "netlify login");
    h.write(".railway/config.json", &format!("{{\"user\":{{\"token\":\"{}\"}}}}", h.key("rw_", 40)));
    h.want("railway", "railway login");
    h.write(".supabase/access-token", &h.hex("sbp_", 40));
    h.want("supabase", "supabase login");
    let ngrok = match os {
        Os::Linux => ".config/ngrok/ngrok.yml",
        Os::Mac => "Library/Application Support/ngrok/ngrok.yml",
        Os::Windows => "AppData/Local/ngrok/ngrok.yml",
    };
    h.write(ngrok, &format!("version: \"3\"\nagent:\n    authtoken: {}\n", h.key("2a", 46)));
    h.want("ngrok", "authtoken");
    let rclone = if os == Os::Windows { "AppData/Roaming/rclone/rclone.conf" } else { ".config/rclone/rclone.conf" };
    h.write(
        rclone,
        &format!(
            "[box]\ntype = sftp\npass = {}\n[drive]\ntoken = {{\"access_token\":\"{}\",\"refresh_token\":\"{}\"}}\n",
            h.key("o", 40),
            h.key("ya", 40),
            h.key("1//", 60)
        ),
    );
    h.want("storage", "box (pass)");
    h.want("storage", "drive (token)");

    h.write(
        ".claude/.credentials.json",
        &format!(
            "{{\"claudeAiOauth\":{{\"accessToken\":\"{}\",\"refreshToken\":\"{}\",\"expiresAt\":1}}}}",
            h.key("sk-ant-oat01-", 90),
            h.key("sk-ant-ort01-", 90)
        ),
    );
    h.want("anthropic", "Claude Code login");
    h.write(".codex/auth.json", &format!("{{\"OPENAI_API_KEY\":null,\"tokens\":{{\"refresh_token\":\"{}\"}}}}", h.key("rt_", 80)));
    h.want("openai", "Codex login");
    h.write(".gemini/oauth_creds.json", &format!("{{\"refresh_token\":\"{}\"}}", h.key("1//0", 70)));
    h.want("google-login", "Gemini CLI login");
    h.write(".local/share/opencode/auth.json", &format!("{{\"openrouter\":{{\"type\":\"api\",\"key\":\"{}\"}}}}", h.key("k", 60)));
    h.want("ai-tool", "OpenCode, openrouter");
    let copilot = if os == Os::Windows { "AppData/Local/github-copilot/apps.json" } else { ".config/github-copilot/apps.json" };
    h.write(copilot, &format!("{{\"github.com:x\":{{\"user\":\"bob\",\"oauth_token\":\"{}\"}}}}", h.key("ghu_", 36)));
    h.want("github", "Copilot login");
    h.write(".cache/huggingface/token", &h.key("hf_", 34));
    h.want("huggingface", "hf login");
    h.write(
        ".cursor/mcp.json",
        &format!(
            "{{ // servers\n\"mcpServers\":{{\"search\":{{\"command\":\"npx\",\"env\":{{\"SEARCH_API_KEY\":\"{}\"}}}},\"crm\":{{\"url\":\"https://crm.shop.net\",\"headers\":{{\"Authorization\":\"Bearer {}\"}}}},}}}}",
            h.key("z", 32),
            h.key("hd", 32)
        ),
    );
    h.want("project", "SEARCH_API_KEY in search");
    h.want("ai-tool", "header for crm");
    h.write(
        &format!("{app}/Claude/claude_desktop_config.json"),
        &format!("{{\"mcpServers\":{{\"gh\":{{\"env\":{{\"GITHUB_PERSONAL_ACCESS_TOKEN\":\"{}\"}}}}}}}}", h.key("github_pat_", 82)),
    );
    h.want("github", "fine-grained token (GITHUB_PERSONAL_ACCESS_TOKEN) in gh");

    h.write(".ssh/id_ed25519", &ssh_key(&h, "none", "ssh-ed25519"));
    h.write(".ssh/id_ed25519.pub", "ssh-ed25519 AAAA bob@laptop\n");
    h.want("ssh", "id_ed25519 (bob@laptop, ssh-ed25519 SHA256:");
    h.write(".ssh/work", &ssh_key(&h, "aes256-ctr", "ssh-ed25519"));
    h.want("ssh", "work (ssh-ed25519 SHA256:");
    h.write(".ssh/id_sk", &ssh_key(&h, "none", "sk-ssh-ed25519@openssh.com"));
    h.write(".ssh/old_rsa", &pem(&h, "RSA PRIVATE"));
    h.want("ssh", "old_rsa (private key)");
    h.write(".ssh/known_hosts", "web1.shop.net,10.0.0.7 ssh-ed25519 AAAA\n|1|abc|def ssh-ed25519 AAAA\n[git.shop.net]:2222 ssh-rsa AAAA\n");
    h.write(".ssh/config", "Host web\n  HostName web2.shop.net\n");
    let gnupg = if os == Os::Windows { "AppData/Roaming/gnupg" } else { ".gnupg" };
    h.write(
        &format!("{gnupg}/private-keys-v1.d/ABCDEF0123456789ABCDEF0123456789ABCDEF01.key"),
        &format!("Key: (private-key (ecc (d #{}#)))\n", h.hex("", 64)),
    );
    h.want("signing", "keygrip ABCDEF0123456789…");
    h.write(&format!("{app}/sops/age/keys.txt"), &format!("# public key: age1x\n{}\n", h.key("AGE-SECRET-KEY-1", 58).to_uppercase()));
    h.want("age", "secret key");

    let pgpass = if os == Os::Windows { "AppData/Roaming/postgresql/pgpass.conf" } else { ".pgpass" };
    h.write(pgpass, &format!("db.shop.net:5432:*:bob:{}\nlocalhost:5432:*:bob:x\n", h.key("pg", 16)));
    h.want("database", "bob at db.shop.net");
    h.write(".my.cnf", &format!("[client]\nhost=sql.shop.net\nuser=bob\npassword=\"{}\"\n", h.key("my", 16)));
    h.want("database", "bob at sql.shop.net");
    h.write(".bash_history", &format!("ls\ncurl -H 'Authorization: Bearer {}' https://api.x.net\n", h.key("sk-proj-", 80)));
    h.want("openai", "API key");
    h.write(
        ".zshrc",
        &format!("export EDITOR=vim\nexport REPLICATE_API_TOKEN={}\nexport LINEAR_SECRET=\"{}\"\n", h.key("r8_", 37), h.key("l", 30)),
    );
    h.want("other", "Replicate token (REPLICATE_API_TOKEN)");
    h.want("project", "LINEAR_SECRET");
    h.write(
        ".config/stripe/config.toml",
        &format!("[default]\nlive_mode_api_key = \"{}\"\nlive_mode_pub_key = \"pk_live_x\"\n", h.key("rk_live_", 90)),
    );
    h.want("stripe", "stripe login (default, live_mode_api_key)");
    h.write(".sentryclirc", &format!("[auth]\ntoken={}\n", h.hex("sntryu_", 64)));
    h.want("sentry", "sentry-cli login");
    let filezilla = if os == Os::Windows { "AppData/Roaming/FileZilla" } else { ".config/filezilla" };
    let ftp = h.key("ft", 16);
    h.write(&format!("{filezilla}/sitemanager.xml"), &format!("<FileZilla3><Servers><Server>\n<Host>ftp.shop.net</Host>\n<User>bob</User>\n<Pass encoding=\"base64\">{}</Pass>\n</Server></Servers></FileZilla3>", b64(&ftp)));
    h.want("ftp", "bob at ftp.shop.net");

    // Projects
    h.write(
        "work/shop/.env",
        &format!(
            "APP_NAME=shop\nSTRIPE_SECRET_KEY={}\nDATABASE_URL=\"postgres://app:{}@db.shop.net/x\"\nLOCAL_URL=postgres://app:abcdef9@localhost/x\nJWT_SECRET={}\nMAIL_PASSWORD=changeme\nNEXT_PUBLIC_API_KEY=visible1234\n",
            h.key("sk_live_", 60),
            h.key("u", 20),
            h.key("j", 40)
        ),
    );
    h.want("stripe", "live secret key (STRIPE_SECRET_KEY)");
    h.want("database", "DATABASE_URL: app at db.shop.net");
    h.want("project", "JWT_SECRET");
    h.write("work/shop/.env.example", &format!("JWT_SECRET={}\n", h.key("never", 30)));
    h.write(
        "work/shop/.git/config",
        &format!(
            "[remote \"origin\"]\n\turl = https://bob:{}@gitlab.com/shop/shop.git\n[user]\n\temail = bob@work.net\n",
            h.key("glpat-", 20)
        ),
    );
    h.want("gitlab", "bob at gitlab.com");
    h.write(
        "work/blog/wp-config.php",
        &format!("<?php\ndefine( 'DB_PASSWORD', '{}' );\ndefine('AUTH_KEY', 'put your unique phrase here');\n", h.key("wp", 20)),
    );
    h.want("database", "WordPress DB_PASSWORD");
    h.write(
        "work/infra/service-account.json",
        &format!(
            "{{\"type\":\"service_account\",\"client_email\":\"ci@shop.iam.gserviceaccount.com\",\"private_key\":\"{}\"}}",
            pem(&h, "PRIVATE").replace('\n', "\\n")
        ),
    );
    h.want("gcp-key", "ci@shop.iam.gserviceaccount.com");
    h.write("work/infra/tls.key", &pem(&h, "PRIVATE"));
    h.want("key-file", "tls.key (private key)");
    h.write(
        "work/infra/docker-compose.yml",
        &format!(
            "services:\n  bot:\n    environment:\n      - TELEGRAM_TOKEN={}\n      MAIL_SECRET: {}\n",
            h.key("739105826:AA", 33),
            h.key("cm", 24)
        ),
    );
    h.want("telegram", "bot token (TELEGRAM_TOKEN)");
    h.want("project", "MAIL_SECRET");
    h.write("work/rails/config/master.key", &h.hex("", 32));
    h.want("project", "Rails master key");
    h.write("work/net/appsettings.json", &format!("{{\"Mail\":{{\"SendGridKey\":\"{}.{}\"}}}}", h.key("SG.", 22), h.key("", 43)));
    h.want("sendgrid", "API key (SendGridKey) in Mail");
    h.write("work/shop/node_modules/x/.env", &format!("API_KEY={}\n", h.key("never", 30)));
    h
}
