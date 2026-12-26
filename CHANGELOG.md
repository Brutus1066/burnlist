# Changelog

## 1.0.2 - 2026-12-26

- Finds the November build of the testmetest worm, which writes hidden orders for AI assistants into `CLAUDE.md`, `AGENTS.md` and Cursor rules, and starts itself through `.cursor/mcp.json`. The orders are found on their own too, when the hook is already gone.
- An honest `scripts/setup.js` is not reported: the worm's file is several megabytes.

1.0.1 was built but never released: a last check found that it missed orders without a hook.

## 1.0.0 - 2026-12-26

The first release:

- Finds the programs that delete your files when a stolen key is cancelled, under the names known on 2026-12-25 and under others.
- Lists the keys that a program running as you could read, on Windows, macOS and Linux.
- A plan in a safe order, in the terminal, as JSON and as a page to print.
- Follows each key: still here, gone here, cancelled, new.
