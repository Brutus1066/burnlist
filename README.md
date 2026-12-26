# burnlist

A bad package ran on your computer. Which keys did it get, and which do you cancel first?

![burnlist finds a trap, makes a plan and follows each key until it is gone](https://raw.githubusercontent.com/Brutus1066/burnlist/main/docs/burnlist.gif)

A stolen package takes every key it can read: GitHub, npm, cloud, SSH, the lot. The advice is always "rotate all your credentials", and then you are on your own: which ones are there, where are they, and in what order?

The order matters. Several worms of 2026 leave a small program behind that keeps asking GitHub whether the stolen token still works. When you cancel it, that program [deletes your home folder](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised).

burnlist

1. looks for those traps first, and shows how to remove them,
2. lists the keys that a program running as you could read, and where every copy is,
3. puts them in a safe order, with the page to cancel each one and the mistake that leaves a stolen copy working,
4. follows each key until it is cancelled and gone.

It has **no code that uses the network**, never shows a key, and changes nothing that it finds. It works on Windows, macOS and Linux.

You can also run it on a quiet day, to see what there is to steal.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/burnlist/main/install.ps1 | iex
```

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/burnlist/main/install.sh | sh
```

Both check the download's SHA-256 and put `burnlist` on your PATH. Or use `cargo install burnlist --locked` with Rust 1.89 or newer. Every release file has a signed build attestation: `gh attestation verify FILE --repo Brutus1066/burnlist`.

If a thief's program may be running right now, take the computer off the network first. Download burnlist on another computer and carry it over on a USB stick: it is one file and needs nothing else.

## Usage

```sh
burnlist                      # the full-screen view
burnlist traps                # only the traps, in a moment
burnlist scan                 # what could be taken
burnlist plan                 # what to do, in order
burnlist plan --html p.html   # the same as a page, to print or open elsewhere
```

To keep track, press space on a step in the full-screen view, or:

```sh
burnlist start             # remember this plan
burnlist done 5 6 9        # you cancelled these at their services
burnlist check             # look again: what is left, what is gone, what is new
burnlist forget            # delete the saved progress
```

These work with every command that looks:

| Option | What it does |
|---|---|
| `--also FOLDER` | Search this folder for projects too, such as another disk. |
| `--skip FOLDER` | Leave this folder out, for example one with test files. |
| `--home FOLDER` | Look at another home folder, such as one on a mounted disk or in a backup. |
| `--chats` | Search the logs of AI coding tools too. Keys end up there when a tool read a file. |
| `--ascii` | Plain letters instead of ticks and lines. |

`scan`, `plan`, `traps` and `check` have `--json`.

Exit codes: `0` nothing found, `1` keys to cancel, `2` something could not be looked at (or burnlist could not run) and nothing was found, `3` a trap was found.

## What it looks at

| | |
|---|---|
| Code and packages | git, gh, glab, Copilot, npm, pnpm, yarn, PyPI, cargo, RubyGems, Bundler, NuGet, Composer, Maven, Gradle, Docker and Podman logins; GnuPG and age keys |
| Cloud and hosting | AWS (also sign-in and role logins), Google Cloud, Azure, Kubernetes, Vault, Terraform, Pulumi, Cloudflare, DigitalOcean, Fly.io, Vercel, Netlify, Railway, Supabase, ngrok, rclone |
| Servers | SSH keys in `~/.ssh` and those that its `config` names, `.netrc`, FileZilla |
| AI tools | Claude Code, Codex, Gemini CLI, OpenCode, Hugging Face, and MCP settings of Claude, Cursor, VS Code, Windsurf, Zed and others |
| Projects | `.env` files, compose files, `.tfvars`, Terraform state, `appsettings.json`, `wp-config.php`, private keys, git remotes with a password in them |
| Around them | Environment variables, shell start-up files and the shell history |

In places it does not know by name, it recognises about 60 kinds of key by their shape. Three words say how easy a key is to take:

- `plain`: any program running as you can read it.
- `keychain`: not in a file, but the system hands it to programs running as you.
- `passphrase`: a thief also needs the passphrase.

One key in five files is one step, with five places. One password at two servers is two steps. Placeholders such as `changeme` and passwords of databases on `localhost` are left out, and counted.

## The traps

burnlist knows the programs that these reports name: [Wiz](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised), [Checkmarx](https://checkmarx.com/zero-post/mini-shai-hulud-in-tensorlake-a-token-monitor-that-can-wipe-your-home-directory/), [StepSecurity](https://www.stepsecurity.io/blog/tensorlake-npm-compromised-hostage-token-worm), [SafeDep](https://safedep.io/blog/testmetest-npm-worm-miasma-variant), [Ostorlab](https://blog.ostorlab.co/testmetest-npm-worm-github-repos.html) and [Elastic](https://www.elastic.co/security-labs/threat-command/shai-hulud-chaindrop-npm-supply-chain). It also finds any script started at login that both asks GitHub something and deletes your home folder, whatever its name, the hooks that these worms put into `.claude`, `.vscode` and similar folders of your projects, and the hidden orders one of them writes for AI assistants.

It shows the commands that remove a trap and runs none of them. To look by hand, without burnlist: [kindware.dev/token-monitor](https://kindware.dev/token-monitor/).

**No trap found does not mean there is none.** The next worm can use other names. That is why the first step of every plan is to go offline and copy the files you cannot lose.

## "Gone here" is not "cancelled"

Deleting a key from your computer does nothing to the thief's copy. Some logout commands only do that: `cargo logout` deletes your copy, and the token keeps working until you revoke it on crates.io. burnlist can only see this computer, so it keeps the two apart: *gone here* is what it saw, and the tick is your word that you cancelled it at the service.

Advice about a service names the page it is from.

## What it keeps

Nothing, until you start a plan. Then one file, `%LOCALAPPDATA%\burnlist\plan.json` or `~/.local/state/burnlist/plan.json`, readable by you only. It holds the names and places of the keys, and to know each key again a salted Argon2id fingerprint, the way passwords are stored. A long random key cannot be worked out from that. A short password could be guessed with a lot of work, so run `burnlist forget` when you are done.

The page of `plan --html` holds no keys and no fingerprints, but says which keys you have and where. Keep it private.

## Limits

- It reads known places. A program can keep a key where burnlist does not look.
- It does not open browsers, password managers or keychains. The plan has steps for them.
- It looks at one user. Run it for each user, and inside WSL as well as on Windows.
- It does not tell whether a key was stolen or used. Where a service has a log of that, the plan links to it.
- Folders with other people's code and build output, such as `node_modules`, `vendor` and `target`, are not searched. Name one with `--also` to search it.
- Files that are only online, in OneDrive or iCloud, are not downloaded. They are listed as not looked at, like every file that could not be read.
- It is no virus scanner. After a real infection, reinstall the computer: that is the last step of the plan.

To look for keys inside git history, use [gitleaks](https://github.com/gitleaks/gitleaks) or [TruffleHog](https://github.com/trufflesecurity/trufflehog).

## Check the promises

The claims above are tests, in [tests/](https://github.com/Brutus1066/burnlist/tree/main/tests): no network code in the program and none of the usual network libraries underneath it (the Windows program does not even load `ws2_32.dll`), no output that contains a key, no file changed by looking, and every reader fed with broken files.

## Licence

MIT or Apache-2.0, as you like.
