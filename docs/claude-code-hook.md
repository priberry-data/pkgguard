# Package Guard as a Claude Code hook

Coding agents run their own shells, so your shell aliases don't cover them. Claude Code can run a command before
every tool call (a PreToolUse hook) and stop the call. This example stops `npm`, `pnpm`, `yarn`, `pip` and `uv`
installs that Package Guard would refuse, and tells Claude why. The Claude Code side is documented at
https://code.claude.com/docs/en/hooks.

This is an example to copy, not something Package Guard installs. It never changes your settings.

**Not on Windows yet.** Node can't start `pkgguard` by name there, so this script stops every install, good or bad. Use it on
Mac and Linux only. The next version has a built-in hook that works on Windows too.

## 1. Save the hook script

Save this as `.claude/hooks/pkgguard-hook.mjs` in your project (or anywhere, with the path changed below).

```js
#!/usr/bin/env node
// Claude Code PreToolUse hook: runs `pkgguard wrap --dry-run` on each install command in a Bash call.
// Exit 0 = no decision (normal permission flow); exit 2 = block, and stderr is shown to Claude.
import { spawnSync } from "node:child_process";

const TOOLS = new Set(["npm", "pnpm", "yarn", "pip", "pip3", "uv"]);
let input = "";
for await (const chunk of process.stdin) input += chunk;
let command = "";
try {
  command = JSON.parse(input)?.tool_input?.command ?? "";
} catch {
  process.exit(0);
}

// Splits a command line into simple commands and words. Handles quotes, && || ; | and new lines, and drops
// redirections (> file, 2>&1, &> file). It is not a full shell parser: subshells, $(...) and eval are not looked into.
function commands(line) {
  const out = [];
  let words = [], word = "", quote = null, has = false, dropNext = false;
  const endWord = () => { if (has) { if (dropNext) dropNext = false; else words.push(word); } word = ""; has = false; };
  const endCmd = () => { endWord(); if (words.length) out.push(words); words = []; };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === "\\" && quote === '"' && i + 1 < line.length) word += line[++i];
      else word += c;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; has = true; continue; }
    if (c === "\\" && i + 1 < line.length) { word += line[++i]; has = true; continue; }
    if (c === " " || c === "\t") { endWord(); continue; }
    if (c === ">" || c === "<" || (c === "&" && line[i + 1] === ">")) {
      if (/^\d+$/.test(word)) { word = ""; has = false; } else endWord();
      let j = i + 1;
      while (line[j] === ">" || line[j] === "<") j++;
      if (c !== "&" && line[j] === "&") { j++; while (/[0-9-]/.test(line[j] ?? "")) j++; i = j - 1; continue; } // 2>&1
      i = j - 1;
      dropNext = true; // the file name after > or <
      continue;
    }
    if (c === ";" || c === "\n" || c === "|" || c === "&") { endCmd(); continue; }
    word += c; has = true;
  }
  endCmd();
  return out;
}

const problems = [];
for (let words of commands(command)) {
  while (words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]) || words[0] === "sudo" || words[0] === "command")) words = words.slice(1);
  if (/^python3?$/.test(words[0] ?? "") && words[1] === "-m" && words[2] === "pip") words = ["pip", ...words.slice(3)];
  const tool = (words[0] ?? "").split("/").pop();
  if (!TOOLS.has(tool)) continue;
  const r = spawnSync("pkgguard", ["wrap", "--dry-run", tool, "--", ...words.slice(1)], { encoding: "utf8", cwd: process.env.CLAUDE_PROJECT_DIR || process.cwd() });
  if (r.error) { problems.push(`Package Guard could not run (${r.error.code}); install it or remove this hook.`); continue; }
  if (r.status === 1) problems.push(r.stderr.trim());
  else if (r.status !== 0) problems.push(`Package Guard: ${r.stderr.trim()}`);
}
if (problems.length) {
  process.stderr.write(problems.join("\n\n") + "\n");
  process.exit(2);
}
process.exit(0);
```

## 2. Add it to Claude Code's settings

In `.claude/settings.json` (this project) or `~/.claude/settings.json` (every project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "node \"$CLAUDE_PROJECT_DIR/.claude/hooks/pkgguard-hook.mjs\"", "timeout": 300, "onFailure": "block" }
        ]
      }
    ]
  }
}
```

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
- Timeouts: `timeout` is in seconds. Without `"onFailure": "block"`, a PreToolUse hook that times out or fails
  does not stop the call (Claude Code's rule), so the example sets it: if Package Guard can't finish, the install
  waits. The first check of a big lockfile is the slow one (55 to 100 seconds for 160 npm packages on our test
  Mac, 22 Dec 2026); run `pkgguard check` once to fill the cache, and later checks take well under a second.
- `--dry-run` only checks; the install then runs as Claude wrote it. Package Guard does not rewrite the command.
