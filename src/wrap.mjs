// `pkgguard wrap <tool> -- <args>`: reads the packages an install command names, checks them, and then either
// refuses or runs the real tool with exactly the same arguments. It never edits npmrc, pip.conf or shell files.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { classifyNpmSpec, parseRequirement, readProject, cleanNotes, _internal } from "./parsers.mjs";

export const TOOLS = ["npm", "pnpm", "yarn", "pip", "pip3", "uv"];

// Options that take a value (so the value is not read as a package name).
const VALUE_FLAGS = {
  npm: ["--registry", "--prefix", "-C", "--tag", "--workspace", "-w", "--omit", "--include", "--save-prefix", "--cache", "--userconfig", "--globalconfig", "--loglevel", "--install-strategy", "--before", "--otp", "--scope", "--access", "--script-shell", "--node-options"],
  pnpm: ["--registry", "--filter", "-F", "--dir", "-C", "--reporter", "--store-dir", "--virtual-store-dir", "--loglevel", "--config", "--modules-dir", "--lockfile-dir", "--workspace-concurrency"],
  yarn: ["--registry", "--cwd", "--modules-folder", "--network-timeout", "--mutex", "--cache-folder", "--global-folder", "--link-folder", "--use-yarnrc"],
  pip: ["-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--python-version", "--platform", "--abi", "--implementation", "--src", "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--trusted-host", "--global-option", "--config-settings", "-C", "--no-binary", "--only-binary", "--python", "--report", "--timeout", "--retries", "--proxy", "--cert", "--client-cert", "--exists-action", "--keyring-provider"],
  uv: ["--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--group", "--extra", "--optional", "--python", "-p", "--directory", "--project", "-r", "--requirements", "--requirement", "-c", "--constraints", "--constraint", "--rev", "--tag", "--branch", "--package", "--editable", "-e", "--marker", "-m", "--index-strategy", "--keyring-provider", "--resolution", "--prerelease", "--exclude-newer", "--cache-dir", "--config-file", "--color", "--target", "--prefix", "--with", "-w", "--dev-group", "--bounds", "--script", "--build-constraints", "--overrides"],
};

const NPM_INSTALL = new Set(["install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "update", "up", "upgrade", "udpate"]);
const NPM_PROJECT = new Set(["ci", "clean-install", "ic", "install-clean", "isntall-clean", "install-test", "it", "install-ci-test", "cit"]);

// Splits args into options and positionals; options listed in VALUE_FLAGS eat the next arg unless written --x=y.
function scan(tool, args) {
  const vf = new Set(VALUE_FLAGS[tool === "pip3" ? "pip" : tool]);
  const positionals = [];
  const values = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { positionals.push(...args.slice(i + 1)); break; }
    if (a.startsWith("-") && a.length > 1) {
      const eq = a.indexOf("=");
      const flag = eq > 0 ? a.slice(0, eq) : a;
      if (vf.has(flag)) values.push([flag, eq > 0 ? a.slice(eq + 1) : args[++i] ?? ""]);
      else if (tool.startsWith("pip") && /^-[a-zA-Z].+/.test(a) && vf.has(a.slice(0, 2))) values.push([a.slice(0, 2), a.slice(2)]); // pip -rfile.txt
      continue;
    }
    positionals.push(a);
  }
  return { positionals, values };
}

function npmEntry(raw) {
  const s = raw.trim();
  const whole = classifyNpmSpec(s);
  if (whole.notRegistry) return { ecosystem: "npm", name: s, notRegistry: whole.notRegistry, file: "(command)" };
  // A name with an optional @version: "@scope/name@1", "name@^2", "alias@npm:real@1", "name".
  const m = /^(@[^@/\s]+\/[^@/\s]+|[^@/\s]+)(?:@(.*))?$/.exec(s);
  if (!m) return { ecosystem: "npm", name: s, notRegistry: "not a registry package name", file: "(command)" };
  const c = classifyNpmSpec(m[2] ?? "latest");
  if (c.notRegistry) return { ecosystem: "npm", name: m[1], notRegistry: c.notRegistry, file: "(command)" };
  return { ecosystem: "npm", name: c.alias || m[1], direct: true, spec: c.range, file: "(command)" };
}

function pyEntry(raw) {
  const r = parseRequirement(raw);
  return r ? { ecosystem: "PyPI", file: "(command)", direct: true, ...r } : null;
}

// Returns { mode: "pass" | "named" | "project", entries, requirementFiles, customRegistry, project }.
export function parseInstall(tool, args, cwd = process.cwd()) {
  const { positionals, values } = scan(tool, args);
  const val = (...flags) => values.filter(([f]) => flags.includes(f)).map(([, v]) => v);
  const out = { mode: "pass", entries: [], requirementFiles: [], customRegistry: null };
  const [sub, ...rest] = positionals;
  if (tool === "npm" || tool === "pnpm" || tool === "yarn") {
    const reg = val("--registry")[0];
    if (reg && !/^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\/?$/.test(reg)) out.customRegistry = reg;
    let names = null;
    if (tool === "npm") {
      if (sub === undefined) return out;
      if (NPM_PROJECT.has(sub)) out.mode = "project";
      else if (NPM_INSTALL.has(sub)) { if (rest.length) names = rest; else out.mode = "project"; }
    } else if (tool === "pnpm") {
      if (sub === "add") names = rest;
      else if (sub === "install" || sub === "i") { if (rest.length) names = rest; else out.mode = "project"; }
      else if (sub === "update" || sub === "up" || sub === "upgrade") { if (rest.length) names = rest; else out.mode = "project"; }
    } else {
      // yarn: bare `yarn` and `yarn install` install the project; `yarn add`, `yarn global add`, `yarn up`.
      if (sub === undefined || sub === "install") out.mode = "project";
      else if (sub === "add" || sub === "up" || sub === "upgrade") names = rest;
      else if (sub === "global" && rest[0] === "add") names = rest.slice(1);
    }
    if (names && names.length) {
      out.mode = "named";
      out.entries = names.map(npmEntry);
    } else if (names) out.mode = "project"; // an install verb with no names installs the project
  } else if (tool === "pip" || tool === "pip3") {
    if (sub !== "install") return out;
    out.mode = "named";
    const idx = val("-i", "--index-url")[0];
    if (idx && !/^https:\/\/pypi\.org\/simple\/?$/.test(idx)) out.customRegistry = idx;
    out.entries = rest.map(pyEntry).filter(Boolean);
    for (const e of val("-e", "--editable")) out.entries.push({ ecosystem: "PyPI", name: e, notRegistry: "editable install", file: "(command)" });
    out.requirementFiles = val("-r", "--requirement").map((f) => path.resolve(cwd, f));
  } else if (tool === "uv") {
    const idx = val("--index-url", "-i", "--default-index", "--index")[0];
    if (idx && !/^https:\/\/pypi\.org\/simple\/?$/.test(idx)) out.customRegistry = idx;
    let names = null;
    if (sub === "add") names = rest;
    else if (sub === "pip" && rest[0] === "install") names = rest.slice(1);
    else if (sub === "pip" && rest[0] === "sync") { names = []; out.requirementFiles.push(...rest.slice(1).map((f) => path.resolve(cwd, f))); }
    else if (sub === "tool" && rest[0] === "install") names = rest.slice(1);
    else if (sub === "sync" || sub === "lock") out.mode = "project";
    if (names) {
      out.mode = "named";
      out.entries = names.map(pyEntry).filter(Boolean);
      for (const w of val("--with", "-w")) { const e = pyEntry(w); if (e) out.entries.push(e); }
      for (const e of val("--editable", "-e")) out.entries.push({ ecosystem: "PyPI", name: e, notRegistry: "editable install", file: "(command)" });
      out.requirementFiles.push(...val("-r", "--requirements", "--requirement").map((f) => path.resolve(cwd, f)));
    }
  }
  if (out.customRegistry) {
    // Names are not sent to the public registry when the command uses another one.
    out.entries = out.entries.map((e) => (e.notRegistry ? e : { ...e, notRegistry: "the command uses another package registry or index" }));
  }
  return out;
}

// The packages a wrapped command would install: named ones, requirement files, or the project's lockfiles.
export function entriesFor(parsed, cwd) {
  if (parsed.mode === "project") return readProject(cwd);
  const entries = [...parsed.entries];
  const notes = [];
  for (const f of parsed.requirementFiles) {
    const col = new _internal.Collector();
    _internal.fromRequirements(f, col, path.dirname(f), 0, new Set());
    if (!fs.existsSync(f)) notes.push({ file: path.basename(f), reason: "requirements file not found" });
    entries.push(...col.entries.map((e) => (parsed.customRegistry && !e.notRegistry ? { ...e, notRegistry: "the command uses another package registry or index" } : e)));
    notes.push(...col.notes);
  }
  return { entries, notes: cleanNotes(notes), files: [] };
}

// ---------- running the real tool ----------

function isRunnable(f, platform) {
  try {
    if (!fs.statSync(f).isFile()) return false;
    if (platform !== "win32") fs.accessSync(f, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

// Finds `cmd` on PATH the way the shell would (PATHEXT on Windows). `exists` is for tests.
export function resolveCommand(cmd, env = process.env, platform = process.platform, exists = isRunnable) {
  const p = platform === "win32" ? path.win32 : path.posix;
  const sep = platform === "win32" ? ";" : ":";
  const exts = platform === "win32" ? (env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean) : [""];
  const PATH = env.PATH ?? env.Path ?? "";
  for (const dir of PATH.split(sep)) {
    if (!dir) continue;
    for (const ext of exts) {
      const f = p.join(dir, cmd + ext.toLowerCase());
      if (exists(f, platform)) return f;
    }
  }
  return null;
}

// cmd.exe quoting for running a .cmd/.bat shim, as cross-spawn does it (https://github.com/moxystudio/node-cross-spawn,
// lib/util/escape.js): quote each argument for the C runtime, then put ^ before every cmd.exe meta character.
const CMD_META = /([()\][%!^"`<>&|;, *?])/g;
export function escapeCmdCommand(s) {
  return s.replace(CMD_META, "^$1");
}
export function escapeCmdArgument(arg) {
  let a = `${arg}`;
  a = a.replace(/(\\*)"/g, '$1$1\\"');
  a = a.replace(/(\\*)$/, "$1$1");
  return `"${a}"`.replace(CMD_META, "^$1");
}

// Returns [file, args, options] for spawnSync. .cmd and .bat need cmd.exe on Windows (Node refuses them otherwise).
export function spawnPlan(resolved, args, platform = process.platform, env = process.env) {
  if (platform === "win32" && /\.(cmd|bat)$/i.test(resolved)) {
    const line = [escapeCmdCommand(path.win32.normalize(resolved)), ...args.map(escapeCmdArgument)].join(" ");
    return [env.ComSpec || env.COMSPEC || "cmd.exe", ["/d", "/s", "/c", `"${line}"`], { windowsVerbatimArguments: true }];
  }
  return [resolved, args, {}];
}

export function runTool(tool, args, { env = process.env, platform = process.platform } = {}) {
  const resolved = resolveCommand(tool, env, platform);
  if (!resolved) return { status: 127, error: `${tool} was not found on PATH` };
  const [file, a, opts] = spawnPlan(resolved, args, platform, env);
  const r = spawnSync(file, a, { stdio: "inherit", shell: false, env: { ...env, PKGGUARD_WRAPPED: "1" }, ...opts });
  if (r.error) return { status: 127, error: `${tool} could not be started: ${r.error.code || r.error.message}` };
  return { status: r.status ?? (r.signal ? 1 : 0) };
}
