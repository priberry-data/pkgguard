// `pkgguard hook`: a Claude Code PreToolUse hook. Reads the tool call on stdin, runs `pkgguard wrap --dry-run` on each
// install command in it, and exits 2 (block; stderr goes to Claude) when one would be refused. Exit 0 = no decision,
// the normal permission flow. Built in, not a script to copy: on Windows, Node can't start `pkgguard` by name (npm makes
// it a .cmd file) and going through a shell would hand the agent's text to that shell. This starts our own file instead.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { TOOLS } from "./wrap.mjs";

// Splits a command line into simple commands and words. Handles quotes, && || ; | and new lines, and drops
// redirections (> file, 2>&1, &> file). It is not a full shell parser: subshells, $(...) and eval are not looked into.
export function commands(line, escape = "\\") {
  const out = [];
  let words = [], word = "", quote = null, has = false, dropNext = false;
  const endWord = () => { if (has) { if (dropNext) dropNext = false; else words.push(word); } word = ""; has = false; };
  const endCmd = () => { endWord(); if (words.length) out.push(words); words = []; };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === escape && quote === '"' && i + 1 < line.length) word += line[++i];
      else word += c;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; has = true; continue; }
    if (c === escape && i + 1 < line.length) { word += line[++i]; has = true; continue; }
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

// The install commands in a line, each with the folder it would run in (a plain `cd folder` is followed).
export function installs(line, { cwd, powershell = false } = {}) {
  const out = [];
  let dir = cwd;
  for (let words of commands(line, powershell ? "`" : "\\")) {
    while (words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]) || words[0] === "sudo" || words[0] === "command")) words = words.slice(1);
    const name = (words[0] ?? "").split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|cmd|ps1)$/, "");
    if (name === "cd" && words.length === 2) {
      const to = path.resolve(dir, words[1]);
      if (fs.existsSync(to)) dir = to;
      continue;
    }
    if (/^(python[\d.]*|py)$/.test(name) && words[1] === "-m" && words[2] === "pip") out.push({ tool: "pip", args: words.slice(3), cwd: dir });
    else if (TOOLS.includes(name)) out.push({ tool: name, args: words.slice(1), cwd: dir });
  }
  return out;
}

export function runHook(input, bin) {
  let call;
  try {
    call = JSON.parse(input);
  } catch {
    return { code: 0, message: "" };
  }
  const command = call?.tool_input?.command;
  if (typeof command !== "string") return { code: 0, message: "" };
  const start = [call.cwd, process.env.CLAUDE_PROJECT_DIR].find((d) => typeof d === "string" && fs.existsSync(d)) || process.cwd();
  const problems = [];
  for (const { tool, args, cwd } of installs(command, { cwd: start, powershell: call.tool_name === "PowerShell" })) {
    const r = spawnSync(process.execPath, [bin, "wrap", "--dry-run", tool, "--", ...args], { encoding: "utf8", cwd, windowsHide: true });
    if (r.error) problems.push(`Package Guard could not run (${r.error.code}).`);
    else if (r.status !== 0) problems.push(r.stderr.trim() || `Package Guard stopped with code ${r.status}.`);
  }
  return problems.length ? { code: 2, message: `${problems.join("\n\n")}\n` } : { code: 0, message: "" };
}
