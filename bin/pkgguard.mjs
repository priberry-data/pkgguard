#!/usr/bin/env node
// Package Guard command line. See README.md.
import fs from "node:fs";
import path from "node:path";
import { VERSION } from "../src/version.mjs";
import { FILES, readProject } from "../src/parsers.mjs";
import { checkEntries, SEVERITIES, sevRank } from "../src/check.mjs";
import { Cache, defaultCacheDir } from "../src/cache.mjs";
import { readTransport, transportNotice, NetError } from "../src/net.mjs";
import { toText, toJson, toSarif } from "../src/report.mjs";
import { TOOLS, parseInstall, entriesFor, runTool } from "../src/wrap.mjs";
import { setupText } from "../src/setup.mjs";
import { fileURLToPath } from "node:url";
import { runHook } from "../src/hook.mjs";

const HELP = `Package Guard ${VERSION}: checks npm and PyPI packages for known malware, made-up names, lookalike names,
brand-new versions, install scripts and compromise notices, before you install them.

Usage:
  pkgguard check [folder]                 Check package.json, lockfiles, requirements.txt, poetry.lock, uv.lock
                                          (pkgguard alone, in a project folder, does the same)
  pkgguard wrap <tool> -- <args...>       Check what an install command names, then run it unchanged (or refuse)
                                          tool: npm, pnpm, yarn, pip, pip3, uv
  pkgguard setup [--shell <name>]         Print shell aliases to add yourself (bash, zsh, fish, powershell)
  pkgguard hook                           For Claude Code: check the install commands it is about to run
                                          (how to add it: docs/claude-code-hook.md)

Options:
  --json | --sarif        Machine-readable output (check; wrap --dry-run accepts --json)
  --offline               No network: use the cache only; anything not cached is "not checked"
  --min-age <days>        A version younger than this is flagged (default 2)
  --fail-on <level>       critical, high (default), medium, low or none: the exit code is 1 at this level or above
  --cache-dir <dir>       Cache folder (default: your user cache folder; or PKGGUARD_CACHE_DIR)
  --now <time>            Use this ISO time as "now" (for repeatable results)
  --allow-unchecked       check: exit 0 even if some registry packages could not be looked up, or none were found;
                          wrap: run even then (offline with no cache, network error)
  wrap only:
  --dry-run               Check and print the decision, but don't run the tool (exit 0 = would run, 1 = would refuse)

Exit codes: 0 nothing at --fail-on or above; 1 findings at --fail-on or above (wrap: refused); 2 usage error;
3 (check) nothing at --fail-on or above, but some registry packages could not be looked up, or the folder has no
package files.
Network: only api.osv.dev, registry.npmjs.org and pypi.org, read-only (plus OSV's batch query).
`;

function parseOptions(argv, { stopAtTool = false } = {}) {
  const o = { json: false, sarif: false, offline: false, minAgeDays: 2, failOn: "high", cacheDir: null, now: null, dryRun: false, allowUnchecked: false, shell: null, rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (stopAtTool && !a.startsWith("-")) { o.rest = argv.slice(i); break; }
    if (a === "--json") o.json = true;
    else if (a === "--sarif") o.sarif = true;
    else if (a === "--offline") o.offline = true;
    else if (a === "--min-age") { o.minAgeDays = Number(next()); if (!Number.isFinite(o.minAgeDays) || o.minAgeDays < 0) throw new Error("--min-age needs a number of days"); }
    else if (a === "--fail-on") { o.failOn = next(); if (![...SEVERITIES, "none"].includes(o.failOn)) throw new Error("--fail-on must be critical, high, medium, low or none"); }
    else if (a === "--cache-dir") o.cacheDir = next();
    else if (a === "--now") { const t = Date.parse(next()); if (!Number.isFinite(t)) throw new Error("--now needs an ISO time"); o.now = t; }
    else if (a === "--dry-run") o.dryRun = true;
    else if (a === "--allow-unchecked") o.allowUnchecked = true;
    else if (a === "--shell") o.shell = next();
    else if (a === "--") { o.rest.push(...argv.slice(i + 1)); break; }
    else if (a.startsWith("-")) throw new Error(`unknown option ${a}`);
    else o.rest.push(a);
  }
  if (o.json && o.sarif) throw new Error("choose --json or --sarif, not both");
  return o;
}

function context(o) {
  const transport = readTransport();
  return {
    now: o.now ?? Date.now(),
    offline: o.offline,
    minAgeDays: o.minAgeDays,
    cache: new Cache(o.cacheDir ?? defaultCacheDir()),
    transport,
    notice: transportNotice(transport),
  };
}

const atOrAbove = (findings, failOn) => failOn !== "none" && findings.some((f) => sevRank(f.severity) <= sevRank(failOn));

async function cmdCheck(o) {
  if (o.rest.length > 1) throw new Error("check takes one folder. To check packages by name: pkgguard wrap --dry-run npm install <names>");
  const target = o.rest[0] ?? ".";
  const dir = path.resolve(target);
  // A mistyped path must never look like a clean result.
  const stat = fs.statSync(dir, { throwIfNoEntry: false });
  if (!stat) throw new Error(`there is no folder ${target}`);
  if (!stat.isDirectory()) throw new Error(`${target} is a file; check takes the folder it is in`);
  const ctx = context(o);
  const project = readProject(dir);
  const result = await checkEntries(project.entries, ctx);
  Object.assign(result, { notes: project.notes, transport: ctx.notice, offline: o.offline });
  if (!project.files.length) result.notes.push({ file: target, reason: "no package.json, lockfile, requirements.txt, poetry.lock or uv.lock found here" });
  const meta = { command: "check", target, files: project.files, settings: { minAgeDays: o.minAgeDays, offline: o.offline, failOn: o.failOn } };
  process.stdout.write(o.json ? toJson(result, meta) : o.sarif ? toSarif(result) : toText(result, { title: `checked ${target} (${project.files.join(", ") || "no package files"})` }));
  if (atOrAbove(result.findings, o.failOn)) return 1;
  return (!project.files.length || result.notChecked.some((n) => n.kind === "failed")) && !o.allowUnchecked ? 3 : 0;
}

async function cmdWrap(argv) {
  const o = parseOptions(argv, { stopAtTool: true });
  let [tool, ...args] = o.rest;
  if (!tool) throw new Error("wrap needs a tool: npm, pnpm, yarn, pip, pip3 or uv");
  if (!TOOLS.includes(tool)) throw new Error(`wrap supports ${TOOLS.join(", ")}; not ${tool}`);
  if (args[0] === "--") args = args.slice(1);
  const depth = Number(process.env.PKGGUARD_WRAP_DEPTH || 0);
  if (depth >= 5) throw new Error(`Package Guard was started inside itself ${depth} times: is a "${tool}" on PATH calling pkgguard again?`);
  const parsed = parseInstall(tool, args, process.cwd());
  const notice = transportNotice(readTransport());
  const run = () => {
    if (o.dryRun) return 0;
    const r = runTool(tool, args, { env: { ...process.env, PKGGUARD_WRAP_DEPTH: String(depth + 1) } });
    if (r.error) process.stderr.write(`pkgguard: ${r.error}\n`);
    return r.status;
  };
  if (parsed.mode === "pass") {
    if (notice) process.stderr.write(`pkgguard: ${notice}\n`);
    if (o.dryRun) process.stderr.write(`pkgguard: ${tool} ${args[0] ?? ""} installs nothing Package Guard reads; it would run unchanged.\n`);
    return run();
  }
  const ctx = context(o);
  const { entries, notes } = entriesFor(parsed, process.cwd());
  const result = await checkEntries(entries, ctx);
  Object.assign(result, { notes, transport: ctx.notice, offline: o.offline });
  const blocking = o.failOn === "none" ? [] : result.findings.filter((f) => sevRank(f.severity) <= sevRank(o.failOn));
  const failed = result.notChecked.filter((n) => n.kind === "failed");
  const refuse = blocking.length > 0 || (failed.length > 0 && !o.allowUnchecked);
  const what = parsed.mode === "project" ? "the project's packages" : `${entries.length} package${entries.length === 1 ? "" : "s"} named in the command`;
  if (o.json) {
    process.stdout.write(toJson(result, { command: "wrap", tool, args, decision: refuse ? "refuse" : "run", settings: { minAgeDays: o.minAgeDays, offline: o.offline, failOn: o.failOn } }));
  } else if (refuse || result.findings.length || result.notChecked.length || o.dryRun) {
    process.stderr.write(toText(result, { title: `${tool} ${args.join(" ")}: checked ${what}` }));
  } else if (notice) process.stderr.write(`pkgguard: ${notice}\n`);
  if (refuse) {
    const why = [];
    if (blocking.length) why.push(`${blocking.length} finding${blocking.length === 1 ? "" : "s"} at ${o.failOn} or above`);
    if (failed.length && !o.allowUnchecked) why.push(`${failed.length} package${failed.length === 1 ? "" : "s"} could not be checked (use --allow-unchecked to run anyway)`);
    process.stderr.write(`\nPackage Guard stopped this ${tool} command: ${why.join("; ")}. Nothing was installed.\n`);
    return 1;
  }
  if (o.dryRun) { process.stderr.write(`\nPackage Guard would run this ${tool} command.\n`); return 0; }
  return run();
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  // Bare `pkgguard` in a project folder checks it, like the other Priberry tools; anywhere else it prints the help.
  if (!cmd && FILES.some((f) => fs.existsSync(path.resolve(f)))) return cmdCheck(parseOptions([]));
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") { process.stdout.write(HELP); return cmd ? 0 : 2; }
  if (cmd === "--version" || cmd === "-v" || cmd === "version") { process.stdout.write(`${VERSION}\n`); return 0; }
  if (cmd === "check") return cmdCheck(parseOptions(rest));
  if (cmd === "wrap") return cmdWrap(rest);
  if (cmd === "setup") { const o = parseOptions(rest); process.stdout.write(setupText(o.shell)); return 0; }
  if (cmd === "hook") {
    if (process.stdin.isTTY) throw new Error("hook is started by Claude Code, with the command to check on stdin. How to add it: docs/claude-code-hook.md");
    const { code, message } = runHook(fs.readFileSync(0, "utf8"), fileURLToPath(import.meta.url));
    process.stderr.write(message);
    return code;
  }
  throw new Error(`unknown command ${cmd} (try pkgguard --help)${/^[.~\/\\]|[\/\\]/.test(cmd) || cmd.startsWith("--") ? `. To check a folder: pkgguard check ${cmd.startsWith("--") ? argv.join(" ") : cmd}` : ""}`);
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e) => {
    process.stderr.write(`pkgguard: ${e instanceof NetError || e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 2;
  },
);
