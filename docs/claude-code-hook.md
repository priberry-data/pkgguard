# Package Guard as a Claude Code hook

Coding agents run their own shells, so your shell aliases don't cover them. Claude Code can run a command before
every tool call (a PreToolUse hook) and stop the call. `pkgguard hook` stops `npm`, `pnpm`, `yarn`, `pip` and `uv`
installs that Package Guard would refuse, and tells Claude why. The Claude Code side is documented at
https://code.claude.com/docs/en/hooks.

You add it yourself. Package Guard never changes your settings.

## Set it up

1. Install Package Guard for good, so the hook can find it: `npm install -g @priberry/pkgguard`
2. Add this to `.claude/settings.json` (this project) or `~/.claude/settings.json` (every project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          { "type": "command", "command": "pkgguard hook", "timeout": 300, "onFailure": "block" }
        ]
      }
    ]
  }
}
```

It is the same on Mac, Windows and Linux. `onFailure` needs Claude Code 2.1.295 or later.

3. Try it. This asks about a package that doesn't exist, and should print a reason and not install anything:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"pip install reqeusts"}}' | pkgguard hook
```

If you copied the script from an earlier version of this page, replace it with this. On Windows that script blocked every
install, because Node can't start `pkgguard` by name there.

## What Claude sees

When Claude runs `pip install reqeusts`, the call is blocked and Claude gets Package Guard's reason (real output,
22 Dec 2026):

```
HIGH     PyPI reqeusts
         Not on the registry (possibly a made-up name) [not-found]
         There is no package by this name on PyPI. A coding assistant may have made the name up, and anyone could
         register it later and fill it with malware. The name is one letter away from "requests".
         Instead: requests
         In: (command)

Package Guard stopped this pip command: 1 finding at high or above. Nothing was installed.
```

Claude can then install the package it meant. Findings below `--fail-on` (default high), such as install scripts,
don't block, and the hook shows them to no one; run `pkgguard check` to see them.

## Limits

- The hook reads plain commands. An install hidden in `$(...)`, `eval`, a script file, or `npx`/`bunx` is not seen.
- It follows a plain `cd folder && npm ci`. If the folder doesn't exist yet (`git clone ... && cd ... && npm ci`), its packages
  can't be checked before the command runs.
- Timeouts: `timeout` is in seconds. Without `"onFailure": "block"`, a PreToolUse hook that times out or fails
  does not stop the call (Claude Code's rule), so the example sets it: if Package Guard can't finish, the install
  waits. The first check of a big lockfile is the slow one (55 to 100 seconds for 160 npm packages on our test
  Mac, 22 Dec 2026); run `pkgguard check` once to fill the cache, and later checks take well under a second.
- `--dry-run` only checks; the install then runs as Claude wrote it. Package Guard does not rewrite the command.
