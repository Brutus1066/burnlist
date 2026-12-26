//! What each kind of key opens, and how to cancel it. Only steps that the service's own
//! documentation confirms are written as fact; `source` is the page that says so.
//! Checked on 2026-12-25.

use Step::*;

/// The parts of the plan, in the order to work through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    Stop,
    Accounts,
    Spread,
    Cloud,
    Servers,
    Services,
    Projects,
    After,
}

impl Step {
    pub const ALL: [Step; 8] = [Stop, Accounts, Spread, Cloud, Servers, Services, Projects, After];

    pub fn title(self) -> &'static str {
        match self {
            Stop => "Stop it first",
            Accounts => "The accounts that open the others",
            Spread => "Code and packages",
            Cloud => "Cloud and hosting",
            Servers => "Servers",
            Services => "Payments, AI, chat and other services",
            Projects => "Passwords inside your projects",
            After => "Afterwards",
        }
    }

    pub fn why(self) -> &'static str {
        match self {
            Stop => "While the thief's program runs here, it can take every new key as well.",
            Accounts => "Whoever reads your email can reset nearly every other password.",
            Spread => "With these, someone can publish as you and pass the attack on to everybody who uses your work.",
            Cloud => "These cost money by the minute, and reach data and servers.",
            Servers => "A copied SSH key works until you remove it from every server that trusts it.",
            Services => "These get used up or resold. Payment keys come first.",
            Projects => "Change them where they are set, then in every place that uses them.",
            After => "Cancelling a key stops new use. It does not undo what was done with it.",
        }
    }
}

pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    pub step: Step,
    /// What someone who has it can do.
    pub opens: &'static str,
    /// What to do, one line each.
    pub cancel: &'static [&'static str],
    /// The page to do it on.
    pub url: Option<&'static str>,
    /// The mistake that leaves a stolen copy working.
    pub trap: Option<&'static str>,
    /// Where to see whether it was used.
    pub look: Option<&'static str>,
    pub source: Option<&'static str>,
}

const BASE: Service = Service { id: "", name: "", step: Services, opens: "", cancel: &[], url: None, trap: None, look: None, source: None };

pub fn get(id: &str) -> &'static Service {
    CATALOG.iter().find(|s| s.id == id).unwrap_or(&CATALOG[CATALOG.len() - 1])
}

pub fn is_known(id: &str) -> bool {
    CATALOG.iter().any(|s| s.id == id)
}

/// Place in the catalogue, which is also the order inside a step.
pub fn rank(id: &str) -> usize {
    CATALOG.iter().position(|s| s.id == id).unwrap_or(CATALOG.len())
}

/// Steps everyone has to do, whatever was found.
pub fn is_manual(id: &str) -> bool {
    id.starts_with("do-")
}

pub static CATALOG: &[Service] = &[
    // ---- Stop
    Service {
        id: "do-offline",
        name: "Take this computer off the network",
        step: Stop,
        opens: "A thief's program that is still running can take the new keys too, or wait for you to cancel one and then delete your files.",
        cancel: &[
            "Turn off Wi-Fi and pull the cable.",
            "Copy the files you cannot lose to a drive, then unplug that drive.",
            "Run burnlist traps, and clear what it finds.",
            "Do every step below from another computer or your phone.",
        ],
        trap: Some("Do not create new keys on this computer until it has been reinstalled."),
        ..BASE
    },
    // ---- Accounts
    Service {
        id: "do-email",
        name: "Your main email account",
        step: Accounts,
        opens: "Password resets for nearly everything else.",
        cancel: &[
            "Change the password.",
            "Sign out all other devices.",
            "Look for forwarding rules, recovery addresses and connected apps you did not add.",
            "Turn on two-step login if it is off.",
        ],
        ..BASE
    },
    Service {
        id: "do-passwords",
        name: "Your password manager",
        step: Accounts,
        opens: "Everything in it, if it was unlocked while the bad program ran.",
        cancel: &[
            "Change the master password and sign out all devices.",
            "If it was unlocked at that time, change the passwords in it as well, the important ones first.",
        ],
        ..BASE
    },
    Service {
        id: "do-browser",
        name: "Browser logins",
        step: Accounts,
        opens: "Sites you are signed in to. A copied session cookie needs no password and no two-step code.",
        cancel: &[
            "On each important site, use \"sign out everywhere\" or \"end all sessions\".",
            "Change the passwords that the browser had saved.",
        ],
        trap: Some("Signing out in the browser is not enough on many sites: end the sessions in the site's security settings."),
        ..BASE
    },
    // ---- Spread
    Service {
        id: "github",
        name: "GitHub",
        step: Spread,
        opens: "Read and change your repositories, add workflows, and read their secrets while they run.",
        cancel: &[
            "ghp_ and github_pat_ tokens: Settings > Developer settings > Personal access tokens > Delete.",
            "gho_ tokens (the gh program): Settings > Applications > Authorized OAuth Apps > Revoke.",
            "Then check Settings > SSH and GPG keys, and the deploy keys of your repositories.",
        ],
        url: Some("https://github.com/settings/tokens"),
        trap: Some("Clear wipe-on-revoke traps before you cancel this one. Several 2026 worms watch exactly this token."),
        look: Some("https://github.com/settings/security-log"),
        source: Some("https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation"),
    },
    Service {
        id: "npm",
        name: "npm",
        step: Spread,
        opens: "Publish new versions of your packages.",
        cancel: &["npmjs.com > your picture > Access Tokens > delete each one.", "Or: npm token list, then npm token delete ID."],
        url: Some("https://www.npmjs.com/settings/~/tokens"),
        trap: Some("It can take up to an hour before npm really refuses a deleted token. Look at your packages again after that."),
        source: Some("https://docs.npmjs.com/revoking-access-tokens"),
        ..BASE
    },
    Service {
        id: "gitlab",
        name: "GitLab",
        step: Spread,
        opens: "Read and change your projects and their pipelines.",
        cancel: &["Edit profile > Access > Personal access tokens > Revoke."],
        url: Some("https://gitlab.com/-/user_settings/personal_access_tokens"),
        look: Some("The token list shows when each token was last used, and from which addresses."),
        source: Some("https://docs.gitlab.com/user/profile/personal_access_tokens/"),
        ..BASE
    },
    Service {
        id: "atlassian",
        name: "Bitbucket and Atlassian",
        step: Spread,
        opens: "Your Bitbucket repositories, Jira and Confluence.",
        cancel: &["Atlassian account > Security > API tokens > Revoke, or Revoke all."],
        url: Some("https://id.atlassian.com/manage-profile/security/api-tokens"),
        source: Some("https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/"),
        ..BASE
    },
    Service {
        id: "git",
        name: "Git server login",
        step: Spread,
        opens: "Read and change repositories on that server.",
        cancel: &["Sign in to that server and delete the token, or change the password."],
        trap: Some("Deleting it from this computer does not cancel it on the server."),
        ..BASE
    },
    Service {
        id: "pypi",
        name: "PyPI",
        step: Spread,
        opens: "Publish new versions of your Python packages.",
        cancel: &["pypi.org > Account settings > API tokens > remove the token."],
        url: Some("https://pypi.org/manage/account/"),
        source: Some("https://docs.pypi.org/your-account/managing-your-account/"),
        ..BASE
    },
    Service {
        id: "crates",
        name: "crates.io",
        step: Spread,
        opens: "Publish new versions of your Rust crates.",
        cancel: &["crates.io > Account settings > API Tokens > Revoke."],
        url: Some("https://crates.io/settings/tokens"),
        trap: Some("cargo logout only deletes your copy. The token keeps working until you revoke it on the site."),
        source: Some("https://doc.rust-lang.org/cargo/commands/cargo-logout.html"),
        ..BASE
    },
    Service {
        id: "rubygems",
        name: "RubyGems",
        step: Spread,
        opens: "Publish new versions of your gems.",
        cancel: &["rubygems.org > Settings > API keys > Delete, or Reset to delete all."],
        url: Some("https://rubygems.org/profile/api_keys"),
        look: Some("The key list shows when each key was last used."),
        source: Some("https://guides.rubygems.org/api-key-scopes"),
        ..BASE
    },
    Service {
        id: "nuget",
        name: "NuGet",
        step: Spread,
        opens: "Publish new versions of your .NET packages, or read a private feed.",
        cancel: &["nuget.org > your name > API Keys > Delete.", "For a private feed: cancel it at the company that runs the feed."],
        url: Some("https://www.nuget.org/account/apikeys"),
        source: Some("https://learn.microsoft.com/en-us/nuget/nuget-org/scoped-api-keys"),
        ..BASE
    },
    Service {
        id: "packages",
        name: "Package registry login",
        step: Spread,
        opens: "Read or publish packages on that registry.",
        cancel: &["Sign in to that registry and delete the token, or change the password."],
        trap: Some("Deleting it from this computer does not cancel it at the registry."),
        ..BASE
    },
    Service {
        id: "docker",
        name: "Container registry",
        step: Spread,
        opens: "Push images as you, and pull private ones.",
        cancel: &[
            "Docker Hub: Account settings > Personal access tokens > Delete.",
            "Other registries: delete the token where you made it.",
        ],
        url: Some("https://app.docker.com/settings/personal-access-tokens"),
        look: Some("The token list shows when each one was last used."),
        source: Some("https://docs.docker.com/security/access-tokens/personal-access-tokens/"),
        ..BASE
    },
    Service {
        id: "signing",
        name: "Signing key (GnuPG)",
        step: Spread,
        opens: "Sign commits, releases and mail as you.",
        cancel: &[
            "Make a revocation certificate and publish the revoked key.",
            "Remove the old key from GitHub or GitLab and add the new one.",
        ],
        trap: Some("Do not only delete it: people who have your public key go on trusting it until it is revoked."),
        ..BASE
    },
    // ---- Cloud
    Service {
        id: "aws",
        name: "AWS",
        step: Cloud,
        opens: "Whatever that user or role may do: start servers on your bill, read storage.",
        cancel: &[
            "IAM > Users > the user > Security credentials > Access keys > Deactivate, then Delete.",
            "Look for users, keys and roles you did not make.",
        ],
        url: Some("https://console.aws.amazon.com/iam/home#/users"),
        trap: Some(
            "Temporary logins made with a stolen key live on until they expire, up to 36 hours. For roles, also use Revoke active sessions.",
        ),
        look: Some("https://console.aws.amazon.com/cloudtrailv2/home#/events"),
        source: Some("https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html"),
    },
    Service {
        id: "aws-sso",
        name: "AWS sign-in (IAM Identity Center)",
        step: Cloud,
        opens: "Every AWS account and role that this sign-in reaches.",
        cancel: &["An administrator: IAM Identity Center > Users > the user > Active sessions > End sessions."],
        trap: Some(
            "aws sso logout only empties the folder on this computer, and ending the session does not end role sessions that were already opened.",
        ),
        look: Some("https://console.aws.amazon.com/cloudtrailv2/home#/events"),
        source: Some("https://docs.aws.amazon.com/singlesignon/latest/userguide/end-active-sessions.html"),
        ..BASE
    },
    Service {
        id: "gcloud",
        name: "Google Cloud sign-in",
        step: Cloud,
        opens: "Everything your Google account may do in Google Cloud.",
        cancel: &["gcloud auth revoke --all", "gcloud auth application-default revoke"],
        trap: Some("These are two separate logins. Revoking one leaves the other working."),
        source: Some("https://docs.cloud.google.com/sdk/gcloud/reference/auth/revoke"),
        ..BASE
    },
    Service {
        id: "gcp-key",
        name: "Google service account key",
        step: Cloud,
        opens: "Everything that service account may do. These keys do not expire by themselves.",
        cancel: &["Google Cloud console > IAM > Service accounts > the account > Keys > Delete."],
        url: Some("https://console.cloud.google.com/iam-admin/serviceaccounts"),
        trap: Some("Deleting the key does not end short logins already made with it. To end those too, disable the service account."),
        source: Some("https://docs.cloud.google.com/iam/docs/keys-create-delete"),
        ..BASE
    },
    Service {
        id: "azure",
        name: "Azure",
        step: Cloud,
        opens: "Everything your account may do in Azure.",
        cancel: &[
            "Have an administrator revoke your sign-in sessions in Microsoft Entra.",
            "For a service principal: delete its secret under App registrations.",
        ],
        trap: Some("az logout only forgets the login on this computer."),
        source: Some("https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0"),
        ..BASE
    },
    Service {
        id: "cloudflare",
        name: "Cloudflare",
        step: Cloud,
        opens: "Depending on the token: DNS, Workers, storage, or a tunnel into your network.",
        cancel: &[
            "API tokens: My Profile > API Tokens > Roll or Delete.",
            "The wrangler login: run wrangler logout, which cancels it at Cloudflare too.",
            "A tunnel: delete it and make a new one.",
        ],
        url: Some("https://dash.cloudflare.com/profile/api-tokens"),
        trap: Some("wrangler logout does not cancel tokens you put in variables or files yourself."),
        source: Some("https://developers.cloudflare.com/fundamentals/api/how-to/roll-token/"),
        ..BASE
    },
    Service {
        id: "kubernetes",
        name: "Kubernetes",
        step: Cloud,
        opens: "The cluster, as that user.",
        cancel: &["Token: delete the service account token or the account.", "Certificate: remove the user's role bindings."],
        trap: Some(
            "Kubernetes cannot revoke a client certificate. Until it expires, only taking away its rights or replacing the cluster's CA helps.",
        ),
        source: Some("https://kubernetes.io/docs/reference/access-authn-authz/authentication/"),
        ..BASE
    },
    Service {
        id: "vault",
        name: "HashiCorp Vault",
        step: Cloud,
        opens: "Every secret that token may read.",
        cancel: &["vault token revoke TOKEN, which also cancels the tokens made from it."],
        trap: Some("The thief may have read the secrets already: change those as well."),
        source: Some("https://developer.hashicorp.com/vault/docs/commands/token/revoke"),
        ..BASE
    },
    Service {
        id: "terraform",
        name: "HCP Terraform",
        step: Cloud,
        opens: "Your workspaces, their state and the secrets in it.",
        cancel: &["Account settings > Tokens > the bin next to the token."],
        url: Some("https://app.terraform.io/app/settings/tokens"),
        trap: Some("terraform logout only deletes your copy. The token keeps working."),
        source: Some("https://developer.hashicorp.com/terraform/cli/commands/logout"),
        ..BASE
    },
    Service {
        id: "pulumi",
        name: "Pulumi",
        step: Cloud,
        opens: "Your stacks, their state and the secrets in it.",
        cancel: &["Your picture > Personal access tokens > Delete token."],
        url: Some("https://app.pulumi.com/account/tokens"),
        trap: Some("pulumi logout only deletes your copy."),
        source: Some("https://www.pulumi.com/docs/administration/concepts/access-tokens/"),
        ..BASE
    },
    Service {
        id: "digitalocean",
        name: "DigitalOcean",
        step: Cloud,
        opens: "Your servers, databases and DNS there.",
        cancel: &["Control panel > API > Tokens > Delete."],
        url: Some("https://cloud.digitalocean.com/account/api/tokens"),
        trap: Some("doctl auth remove only deletes the copy on this computer."),
        source: Some("https://docs.digitalocean.com/reference/api/create-personal-access-token/"),
        ..BASE
    },
    Service {
        id: "vercel",
        name: "Vercel",
        step: Cloud,
        opens: "Deploy to your sites and read their environment variables.",
        cancel: &["Account settings > Tokens > delete the token."],
        url: Some("https://vercel.com/account/tokens"),
        source: Some("https://vercel.com/docs/accounts/access-tokens"),
        ..BASE
    },
    Service {
        id: "netlify",
        name: "Netlify",
        step: Cloud,
        opens: "Deploy to your sites and read their environment variables.",
        cancel: &["User settings > Applications > Personal access tokens.", "A password reset cancels all of them at once."],
        url: Some("https://app.netlify.com/user/applications#personal-access-tokens"),
        source: Some("https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/"),
        ..BASE
    },
    Service {
        id: "fly",
        name: "Fly.io",
        step: Cloud,
        opens: "Your apps, their machines and secrets.",
        cancel: &["fly auth logout, which also cancels the saved login at Fly.io."],
        trap: Some("Tokens in FLY_API_TOKEN are not cancelled by that. For those: fly tokens revoke."),
        source: Some("https://docs.fly.io/flyctl/cmd/fly_auth_logout"),
        ..BASE
    },
    Service {
        id: "heroku",
        name: "Heroku",
        step: Cloud,
        opens: "Your apps, their settings and databases.",
        cancel: &["Change your password, or regenerate the API key in Account settings. Both end the old key."],
        url: Some("https://dashboard.heroku.com/account"),
        source: Some("https://devcenter.heroku.com/articles/authentication"),
        ..BASE
    },
    Service {
        id: "railway",
        name: "Railway",
        step: Cloud,
        opens: "Your projects, their variables and databases.",
        cancel: &["Account > Tokens > delete. It takes effect at once."],
        url: Some("https://railway.com/account/tokens"),
        trap: Some("railway logout is only documented as clearing the login on this computer."),
        source: Some("https://docs.railway.com/integrations/api"),
        ..BASE
    },
    Service {
        id: "supabase",
        name: "Supabase",
        step: Cloud,
        opens: "Your projects and databases.",
        cancel: &["Dashboard > Account > Access Tokens > delete.", "Project keys: Project settings > API keys."],
        url: Some("https://supabase.com/dashboard/account/tokens"),
        trap: Some("supabase logout only deletes your copy."),
        source: Some("https://supabase.com/docs/reference/cli/supabase-logout"),
        ..BASE
    },
    Service {
        id: "ngrok",
        name: "ngrok",
        step: Cloud,
        opens: "Open tunnels in your name.",
        cancel: &["Replace the authtoken in the dashboard."],
        url: Some("https://dashboard.ngrok.com/get-started/your-authtoken"),
        ..BASE
    },
    Service {
        id: "storage",
        name: "Cloud storage or server in rclone",
        step: Cloud,
        opens: "The files in that storage, including backups.",
        cancel: &["Cancel the access at that storage service, or change the password."],
        trap: Some("rclone only hides these passwords. Anyone who has the file can read them, unless you set a configuration password."),
        source: Some("https://rclone.org/docs/#configuration-encryption"),
        ..BASE
    },
    // ---- Servers
    Service {
        id: "ssh",
        name: "SSH key",
        step: Servers,
        opens: "Every server and code host that trusts this key.",
        cancel: &[
            "Make a new key on a clean computer and add it to each server.",
            "Then remove the old line from ~/.ssh/authorized_keys on each server.",
            "Remove it from GitHub, GitLab and others: Settings > SSH keys.",
        ],
        trap: Some("Deleting the key file here cancels nothing. Each server has its own list."),
        look: Some("On a server: last, and the sshd lines in its log."),
        ..BASE
    },
    Service {
        id: "ftp",
        name: "FTP or SFTP password",
        step: Servers,
        opens: "The files on that server. For a website, that means putting code on it.",
        cancel: &["Change the password at the host.", "Look for files on the site that you did not put there."],
        ..BASE
    },
    Service {
        id: "key-file",
        name: "Private key file",
        step: Servers,
        opens: "Whatever it was made for: a server login, a TLS certificate or an app.",
        cancel: &["Find out what uses it, make a new one there, and have a certificate made with it revoked."],
        ..BASE
    },
    Service {
        id: "age",
        name: "age key",
        step: Servers,
        opens: "Every file encrypted to it, such as secrets kept with SOPS.",
        cancel: &[
            "Make a new key and encrypt the files again.",
            "Change the secrets inside: old copies can still be opened with the old key.",
        ],
        ..BASE
    },
    // ---- Services
    Service {
        id: "stripe",
        name: "Stripe",
        step: Services,
        opens: "Refunds, payouts and customer data, as far as the key allows.",
        cancel: &["Dashboard > API keys > Expire key, or Rotate with expiration set to Now."],
        url: Some("https://dashboard.stripe.com/apikeys"),
        trap: Some("Rotating can leave the old key working for up to 7 days unless you choose Now. Webhook secrets are separate."),
        source: Some("https://docs.stripe.com/keys"),
        ..BASE
    },
    Service {
        id: "openai",
        name: "OpenAI",
        step: Services,
        opens: "Use models on your bill.",
        cancel: &["Platform > API keys > delete the key.", "A Codex login: end the session in ChatGPT's security settings."],
        url: Some("https://platform.openai.com/settings/organization/api-keys"),
        trap: Some("codex logout is only documented as clearing the login on this computer."),
        source: Some("https://developers.openai.com/api/reference/overview#authentication"),
        ..BASE
    },
    Service {
        id: "anthropic",
        name: "Anthropic (Claude)",
        step: Services,
        opens: "Use models on your bill, or your Claude account.",
        cancel: &["API key: Claude Console > API keys > Delete.", "A Claude Code login: sign out all sessions in your account settings."],
        url: Some("https://platform.claude.com/keys/api-keys"),
        source: Some("https://platform.claude.com/docs/en/manage-claude/api-keys"),
        ..BASE
    },
    Service {
        id: "google-api",
        name: "Google API key (Gemini, Maps and others)",
        step: Services,
        opens: "Use Google services on your bill.",
        cancel: &["Google Cloud console > APIs & Services > Credentials > delete the key.", "Gemini keys are also listed in AI Studio."],
        url: Some("https://console.cloud.google.com/apis/credentials"),
        source: Some("https://aistudio.google.com/docs/api-key"),
        ..BASE
    },
    Service {
        id: "google-login",
        name: "Google sign-in of a program",
        step: Services,
        opens: "What you allowed that program to do with your Google account.",
        cancel: &["Google Account > Security > Your connections to third-party apps > remove the program."],
        url: Some("https://myaccount.google.com/connections"),
        ..BASE
    },
    Service {
        id: "huggingface",
        name: "Hugging Face",
        step: Services,
        opens: "Your private models and data, and changing them if the token may write.",
        cancel: &["Settings > Access Tokens > Manage > delete."],
        url: Some("https://huggingface.co/settings/tokens"),
        source: Some("https://huggingface.co/docs/hub/security-tokens"),
        ..BASE
    },
    Service {
        id: "ai-tool",
        name: "AI coding tool login",
        step: Services,
        opens: "Your account with that tool, and what it is connected to.",
        cancel: &["End the session in that tool's account settings on its website."],
        trap: Some("Signing out here may leave a copied login working."),
        ..BASE
    },
    Service {
        id: "slack",
        name: "Slack",
        step: Services,
        opens: "Read and write messages as that app or person.",
        cancel: &["Your app's page > OAuth & Permissions > revoke the tokens.", "A webhook address: remove it on the app's page."],
        url: Some("https://api.slack.com/apps"),
        source: Some("https://docs.slack.dev/reference/methods/auth.revoke"),
        ..BASE
    },
    Service {
        id: "discord",
        name: "Discord",
        step: Services,
        opens: "Act as your bot, or post through the webhook.",
        cancel: &[
            "Bot: Developer Portal > your app > Bot > Reset Token.",
            "Webhook: delete it in the server's settings under Integrations.",
        ],
        url: Some("https://discord.com/developers/applications"),
        source: Some("https://docs.discord.com/developers/quick-start/getting-started"),
        ..BASE
    },
    Service {
        id: "telegram",
        name: "Telegram bot",
        step: Services,
        opens: "Act as your bot and read what people write to it.",
        cancel: &["In Telegram, open @BotFather, choose the bot and revoke its token."],
        source: Some("https://core.telegram.org/bots/tutorial"),
        ..BASE
    },
    Service {
        id: "sendgrid",
        name: "SendGrid",
        step: Services,
        opens: "Send mail as your domain.",
        cancel: &["Settings > API Keys > Delete API Key."],
        url: Some("https://app.sendgrid.com/settings/api_keys"),
        source: Some("https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys"),
        ..BASE
    },
    Service {
        id: "sentry",
        name: "Sentry",
        step: Services,
        opens: "Your error reports, which often hold private data.",
        cancel: &[
            "Account settings > Developer Settings > Personal Tokens.",
            "Organisation tokens: Organization Settings > Developer Settings.",
        ],
        source: Some("https://docs.sentry.io/account/auth-tokens/"),
        ..BASE
    },
    Service {
        id: "other",
        name: "Other service",
        step: Services,
        opens: "Whatever that key may do at that service.",
        cancel: &["Sign in to the service, delete the key and make a new one."],
        trap: Some("Signing out on this computer may leave a copied key working."),
        ..BASE
    },
    // ---- Projects
    Service {
        id: "database",
        name: "Database password",
        step: Projects,
        opens: "The data in it, if the database can be reached.",
        cancel: &["Change the user's password in the database, then in the apps that use it."],
        look: Some("The database's own log, for logins from addresses you do not know."),
        ..BASE
    },
    Service {
        id: "project",
        name: "Password or key in a project",
        step: Projects,
        opens: "Depends on the project. Keys that sign logins let someone sign in as anybody.",
        cancel: &["Make a new value and set it everywhere the project runs."],
        ..BASE
    },
    // ---- After
    Service {
        id: "do-look",
        name: "Look at what was done with the keys",
        step: After,
        opens: "New keys, users, workflows, packages or servers that you did not make are how thieves come back.",
        cancel: &[
            "GitHub: the security log, new repositories, workflows and branches.",
            "Registries: versions you did not publish.",
            "Cloud: new users, keys, servers, and the bill.",
        ],
        ..BASE
    },
    Service {
        id: "do-rebuild",
        name: "Reinstall this computer",
        step: After,
        opens: "What was left behind may be more than anyone has found.",
        cancel: &[
            "Reinstall from fresh media, and copy back documents only, no programs.",
            "Then make new keys there, with a passphrase or in a keychain where you can.",
        ],
        ..BASE
    },
    // The last one is used for ids this version does not know.
    Service {
        id: "unknown",
        name: "Unknown service",
        step: Services,
        opens: "Whatever that key may do at that service.",
        cancel: &["Sign in to the service, delete the key and make a new one."],
        ..BASE
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_catalogue_is_complete_and_in_order() {
        let mut ids = HashSet::new();
        let mut last = Step::Stop;
        for s in &CATALOG[..CATALOG.len() - 1] {
            assert!(ids.insert(s.id), "{} is there twice", s.id);
            assert!(s.step >= last, "{} is out of order", s.id);
            last = s.step;
            assert!(!s.opens.is_empty() && !s.cancel.is_empty() && !s.name.is_empty(), "{}", s.id);
            for link in [s.url, s.source].into_iter().flatten() {
                assert!(link.starts_with("https://"), "{link}");
            }
        }
    }

    #[test]
    fn an_id_from_a_newer_version_still_gets_advice() {
        assert_eq!(get("from-the-future").id, "unknown");
        assert!(!is_known("from-the-future"));
    }
}
