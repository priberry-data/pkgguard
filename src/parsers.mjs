// Reads the package lists in a project folder. Hand-written, narrow readers: no YAML or TOML library, nothing is
// evaluated. Every file is size-checked before it is read and every list is capped. Names are kept as written;
// names that break the registry rules are reported later, never put into an address.
//
// Each entry: { ecosystem: "npm" | "PyPI", name, version (exact, or null), spec (range, or null), file,
//   installScript (lockfile says so), notRegistry (why it is not from the public registry, or null) }
import fs from "node:fs";
import path from "node:path";
import { parseSemver, parseRange, satisfies } from "./versions.mjs";
import { cleanText } from "./names.mjs";

export const MAX_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_ENTRIES = 50_000;
const MAX_INCLUDE_DEPTH = 5;

export const FILES = ["package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "requirements.txt", "poetry.lock", "uv.lock"];

class Collector {
  constructor() {
    this.entries = [];
    this.notes = [];
  }
  add(e) {
    if (this.entries.length >= MAX_ENTRIES) {
      if (!this.full) this.notes.push({ file: e.file, reason: `more than ${MAX_ENTRIES} packages; the rest were not read` });
      this.full = true;
      return;
    }
    this.entries.push({ version: null, spec: null, installScript: false, notRegistry: null, ...e });
  }
}

function readCapped(file, col, rel) {
  let st;
  try {
    st = fs.statSync(file);
  } catch {
    return null;
  }
  if (!st.isFile()) return null;
  if (st.size > MAX_FILE_BYTES) {
    col.notes.push({ file: rel, reason: `larger than ${MAX_FILE_BYTES / 1024 / 1024} MB, not read` });
    return null;
  }
  return fs.readFileSync(file, "utf8").replace(/^\ufeff/, "");
}

function parseJson(text, col, rel) {
  try {
    const v = JSON.parse(text);
    return v && typeof v === "object" ? v : null;
  } catch {
    col.notes.push({ file: rel, reason: "not valid JSON, not read" });
    return null;
  }
}

const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
const NPM_REGISTRY = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//;
// Lovable builds apps through its own copy of npm, and lockfiles made there point at it. The packages are npm's, so
// they are looked up on npm by name and version. Other registries may be private: their names are never sent anywhere.
const NPM_MIRROR = /^https:\/\/[a-z0-9-]+-npm\.pkg\.dev\/lovable-core-prod\/sandbox-npm-cache\//;
const onNpm = (address) => NPM_REGISTRY.test(address) || NPM_MIRROR.test(address);
const mirrorOf = (address) => (typeof address === "string" && NPM_MIRROR.test(address) ? "Lovable's copy of npm" : null);

// ---------- npm ----------

// "npm:real@1.0.0" -> { name: "real", rest: "1.0.0" }. Specs that are not from a registry -> { notRegistry }.
export function classifyNpmSpec(spec) {
  const s = String(spec ?? "").trim();
  if (/^npm:/.test(s)) {
    const inner = s.slice(4);
    const at = inner.lastIndexOf("@");
    return at > 0 ? { alias: inner.slice(0, at), range: inner.slice(at + 1) } : { alias: inner, range: "latest" };
  }
  if (/^(workspace|file|link|portal|patch|catalog):/.test(s)) return { notRegistry: `${s.split(":")[0]}: dependency` };
  if (/^(git(\+[a-z]+)?|github|gitlab|bitbucket|gist):/i.test(s) || /\.git(#.*)?$/.test(s)) return { notRegistry: "git dependency" };
  if (/^https?:/i.test(s)) return { notRegistry: "downloaded from an address" };
  if (/^(\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])/.test(s) || /\.(tgz|tar\.gz|tar)$/i.test(s)) return { notRegistry: "local path" };
  if (/^[^@\s/]+\/[^\s/]+$/.test(s)) return { notRegistry: "GitHub shorthand" };
  return { range: s || "latest" };
}

function fromPackageJson(text, col, rel) {
  const pj = parseJson(text, col, rel);
  if (!pj) return;
  for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    for (const [name, spec] of Object.entries(obj(pj[field]))) {
      const c = classifyNpmSpec(spec);
      if (c.notRegistry) col.add({ ecosystem: "npm", name, file: rel, notRegistry: c.notRegistry, direct: true });
      else col.add({ ecosystem: "npm", name: c.alias || name, spec: c.range, file: rel, direct: true });
    }
  }
}

function lockEntry(col, rel, name, version, resolved, installScript) {
  if (typeof version !== "string") return;
  if (/^npm:/.test(version)) {
    const c = classifyNpmSpec(version);
    name = c.alias;
    version = c.range;
  }
  let notRegistry = null;
  if (typeof resolved === "string" && resolved && !onNpm(resolved)) notRegistry = /^https?:/.test(resolved) ? "from another registry or address" : "not from a registry";
  if (!parseSemver(version)) notRegistry = notRegistry || "version is not a registry version";
  col.add({ ecosystem: "npm", name, version: notRegistry ? null : version, file: rel, installScript: !!installScript, notRegistry, mirror: mirrorOf(resolved) });
}

function fromPackageLock(text, col, rel) {
  const lock = parseJson(text, col, rel);
  if (!lock) return;
  const pkgs = obj(lock.packages);
  if (Object.keys(pkgs).length) {
    for (const [key, e] of Object.entries(pkgs)) {
      if (key === "" || !e || typeof e !== "object") continue;
      const i = key.lastIndexOf("node_modules/");
      if (i < 0 || e.link) continue; // workspace folders and links
      const name = typeof e.name === "string" ? e.name : key.slice(i + "node_modules/".length);
      lockEntry(col, rel, name, e.version, e.resolved, e.hasInstallScript);
    }
    return;
  }
  // lockfileVersion 1: a tree of "dependencies".
  const stack = [obj(lock.dependencies)];
  let seen = 0;
  while (stack.length) {
    const deps = stack.pop();
    for (const [name, e] of Object.entries(deps)) {
      if (!e || typeof e !== "object" || ++seen > MAX_ENTRIES * 2) continue;
      lockEntry(col, rel, name, e.version, e.resolved, false);
      if (e.dependencies) stack.push(obj(e.dependencies));
    }
  }
}

function unquote(s) {
  s = s.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) return s.slice(1, -1);
  return s;
}

// pnpm-lock.yaml, lockfile versions 5, 6 and 9. Only the top-level "packages:" map is read.
// v5: /name/1.0.0 or /@s/name/1.0.0_peer   v6: /name@1.0.0(peer@1)   v9: name@1.0.0 or '@s/name@1.0.0'
export function parsePnpmKey(rawKey) {
  let k = unquote(rawKey.replace(/:\s*$/, ""));
  k = k.replace(/^\//, "");
  const v5 = /^(@[^/@]+\/[^/@]+|[^/@]+)\/(\d[^/]*)$/.exec(k);
  if (v5) return { name: v5[1], version: v5[2].split("_")[0] };
  const paren = k.indexOf("(");
  if (paren > 0) k = k.slice(0, paren);
  const at = k.lastIndexOf("@");
  if (at > 0) return { name: k.slice(0, at), version: k.slice(at + 1) };
  const slash = k.lastIndexOf("/");
  if (slash > 0) return { name: k.slice(0, slash), version: k.slice(slash + 1).split("_")[0] };
  return null;
}

function fromPnpmLock(text, col, rel) {
  const lines = text.split(/\r?\n/);
  let inPackages = false;
  let cur = null;
  const flush = () => {
    if (!cur) return;
    const notRegistry = cur.other ? "not from the npm registry" : !parseSemver(cur.version) ? "version is not a registry version" : null;
    col.add({ ecosystem: "npm", name: cur.name, version: notRegistry ? null : cur.version, file: rel, installScript: cur.build, notRegistry });
    cur = null;
  };
  for (const line of lines) {
    if (/^\S/.test(line)) {
      flush();
      inPackages = /^packages:\s*$/.test(line);
      continue;
    }
    if (!inPackages) continue;
    const top = /^ {2}(\S.*):\s*$/.exec(line);
    if (top) {
      flush();
      const k = parsePnpmKey(top[1]);
      cur = k ? { ...k, build: false, other: false } : null;
      continue;
    }
    if (!cur) continue;
    if (/^ {4}requiresBuild:\s*true/.test(line)) cur.build = true;
    if (/^ {4}resolution:.*\b(tarball|directory|repo|commit|type):/.test(line)) cur.other = !/tarball:\s*https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//.test(line);
    const ver = /^ {4}version:\s*(\S+)/.exec(line);
    if (ver && !parseSemver(cur.version)) cur.version = unquote(ver[1]);
  }
  flush();
}

// yarn.lock v1 ("version "1.0.0"") and Yarn Berry ("version: 1.0.0", "resolution: "a@npm:1.0.0"").
function fromYarnLock(text, col, rel) {
  let cur = null;
  const flush = () => {
    if (!cur) return;
    let { name, version, resolved, resolution } = cur;
    let notRegistry = null;
    if (resolution) {
      const at = resolution.lastIndexOf("@", resolution.indexOf(":") > 0 ? resolution.indexOf(":") : undefined);
      const proto = resolution.slice(at + 1);
      if (at > 0) name = resolution.slice(0, at);
      if (!proto.startsWith("npm:")) notRegistry = `${proto.split(":")[0] || "other"} dependency`;
    } else if (resolved && !onNpm(resolved)) notRegistry = "not from the npm registry";
    if (!notRegistry && !parseSemver(version)) notRegistry = "version is not a registry version";
    if (name) col.add({ ecosystem: "npm", name, version: notRegistry ? null : version, file: rel, notRegistry });
    cur = null;
  };
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("#") || !line.trim()) continue;
    if (/^\S/.test(line)) {
      flush();
      if (line.startsWith("__metadata")) continue;
      const first = unquote(line.replace(/:\s*$/, "").split(/,\s*/)[0]);
      let spec = first;
      // "alias@npm:real@^1" -> real
      const npmAlias = /^(@?[^@]+)@npm:(@?[^@]+)@/.exec(spec);
      let name;
      if (npmAlias) name = npmAlias[2];
      else {
        const at = spec.indexOf("@", 1);
        name = at > 0 ? spec.slice(0, at) : spec;
      }
      cur = { name, version: null, resolved: null, resolution: null };
      continue;
    }
    if (!cur) continue;
    const v = /^ {2}version:?\s+"?([^"\s]+)"?/.exec(line);
    if (v) cur.version = v[1];
    const r = /^ {2}resolved:?\s+"?([^"\s]+)"?/.exec(line);
    if (r) cur.resolved = r[1];
    const res = /^ {2}resolution:\s+"?([^"]+)"?/.exec(line);
    if (res) cur.resolution = res[1];
  }
  flush();
}

// Removes trailing commas outside strings, so bun.lock (JSON with trailing commas) can go through JSON.parse.
export function stripTrailingCommas(text) {
  let out = "";
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (c === "\\") { out += text[++i] ?? ""; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (text[j] === "}" || text[j] === "]") continue;
    }
    out += c;
  }
  return out;
}

function fromBunLock(text, col, rel) {
  const lock = parseJson(stripTrailingCommas(text), col, rel);
  if (!lock) return;
  for (const [, e] of Object.entries(obj(lock.packages))) {
    if (!Array.isArray(e) || typeof e[0] !== "string") continue;
    const id = e[0];
    const at = id.lastIndexOf("@");
    if (at <= 0) continue;
    const name = id.slice(0, at), version = id.slice(at + 1);
    const notRegistry = !parseSemver(version) ? `${version.split(":")[0] || "other"} dependency` : typeof e[1] === "string" && e[1] && !onNpm(e[1]) ? "from another registry" : null;
    col.add({ ecosystem: "npm", name, version: notRegistry ? null : version, file: rel, notRegistry });
  }
}

// ---------- Python ----------

// One requirement line (without options): "name[extra]>=1.0; marker" -> entry fields, or a notRegistry reason.
export function parseRequirement(line) {
  const s = line.split(";")[0].trim();
  if (!s) return null;
  const direct = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*@\s*\S+$/.exec(s);
  if (direct) return { name: direct[1], notRegistry: "installed from an address (name @ url)" };
  if (/^(https?|file|git\+[a-z]+|hg\+|svn\+|bzr\+):/i.test(s) || /^(\.{1,2}[\\/]|[\\/]|~|[A-Za-z]:[\\/])/.test(s) || /\.(whl|tar\.gz|zip|tgz)$/i.test(s)) return { notRegistry: "a path or address, not a PyPI name", name: s };
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*|[^\s\[<>=!~;@(]+)\s*(\[[^\]]*\])?\s*(\(?\s*([<>=!~][^;)]*)\)?)?\s*(@\s*(\S+))?\s*$/.exec(s);
  if (!m) return { notRegistry: "could not read this line", name: s };
  if (m[5]) return { name: m[1], notRegistry: "installed from an address (name @ url)" };
  const spec = (m[4] || "").replace(/\s+/g, "");
  const exact = /^===?([^,*]+)$/.exec(spec);
  return { name: m[1], version: exact ? exact[1] : null, spec: exact ? null : spec };
}

function fromRequirements(file, col, root, depth, seen) {
  const rel = path.relative(root, file).split(path.sep).join("/") || path.basename(file);
  const real = (() => { try { return fs.realpathSync(file); } catch { return null; } })();
  if (!real || seen.has(real)) return;
  seen.add(real);
  const text = readCapped(file, col, rel);
  if (text === null) return;
  let customIndex = false;
  const logical = text.replace(/\\\r?\n/g, " ").split(/\r?\n/);
  for (let raw of logical) {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    if (!line) continue;
    const opt = /^(-r|--requirement|-c|--constraint|-e|--editable|-i|--index-url|--extra-index-url|-f|--find-links)(?:\s*=\s*|\s+)(.+)$/.exec(line);
    if (opt) {
      const [, o, val] = opt;
      if (o === "-r" || o === "--requirement") {
        const target = path.resolve(path.dirname(file), val.trim());
        const inside = path.relative(root, target);
        if (depth >= MAX_INCLUDE_DEPTH) col.notes.push({ file: rel, reason: `includes nested deeper than ${MAX_INCLUDE_DEPTH}; ${val.trim()} not read` });
        else if (inside.startsWith("..") || path.isAbsolute(inside)) col.notes.push({ file: rel, reason: `${val.trim()} is outside the folder, not read` });
        else fromRequirements(target, col, root, depth + 1, seen);
      } else if (o === "-e" || o === "--editable") col.add({ ecosystem: "PyPI", name: val.trim(), file: rel, notRegistry: "editable install" });
      else if (o === "-i" || o === "--index-url") {
        if (!/^https:\/\/pypi\.org\/simple\/?$/.test(val.trim())) customIndex = true;
      }
      continue;
    }
    if (line.startsWith("-")) continue; // other pip options (--hash, --no-binary, ...)
    const req = parseRequirement(line.replace(/\s--hash[= ]\S+/g, ""));
    if (!req) continue;
    if (customIndex && !req.notRegistry) req.notRegistry = "uses a custom package index (--index-url), not PyPI";
    col.add({ ecosystem: "PyPI", file: rel, direct: true, ...req });
  }
}

// TOML [[package]] tables (poetry.lock, uv.lock): name, version and source, line by line.
function tomlString(v) {
  const m = /^"((?:[^"\\]|\\.)*)"/.exec(v.trim()) || /^'([^']*)'/.exec(v.trim());
  return m ? m[1].replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\(.)/g, "$1") : null;
}

function fromTomlLock(text, col, rel, kind) {
  let cur = null, table = null;
  const flush = () => {
    if (cur && cur.name) {
      let notRegistry = null;
      if (kind === "uv") {
        if (!cur.source) notRegistry = "no registry source";
        else if (!/registry\s*=\s*"https:\/\/pypi\.org\/simple\/?"/.test(cur.source)) notRegistry = /registry\s*=/.test(cur.source) ? "from another package index" : "not from PyPI";
      } else if (cur.sourceType && cur.sourceType !== "pypi") notRegistry = cur.sourceType === "legacy" ? "from another package index" : `${cur.sourceType} dependency`;
      if (!cur.version && !notRegistry) notRegistry = "no version";
      col.add({ ecosystem: "PyPI", name: cur.name, version: notRegistry ? null : cur.version, file: rel, notRegistry });
    }
    cur = null;
  };
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (t.startsWith("[[")) {
      flush();
      table = t;
      if (t === "[[package]]") cur = {};
      continue;
    }
    if (t.startsWith("[")) { table = t; continue; }
    if (!cur) continue;
    const kv = /^([A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(t);
    if (!kv) continue;
    if (table === "[[package]]") {
      if (kv[1] === "name") cur.name = tomlString(kv[2]);
      else if (kv[1] === "version") cur.version = tomlString(kv[2]);
      else if (kv[1] === "source") cur.source = kv[2];
    } else if (table === "[package.source]" && kv[1] === "type") cur.sourceType = tomlString(kv[2]);
  }
  flush();
}

// Reads every known file in `dir` (not sub-folders). Returns { entries, notes, files }.
export function readProject(dir) {
  const col = new Collector();
  const files = [];
  const has = (f) => { try { return fs.statSync(path.join(dir, f)).isFile(); } catch { return false; } };
  const jsLock = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"].some(has);
  for (const f of FILES) {
    if (!has(f)) continue;
    const full = path.join(dir, f);
    if (f === "requirements.txt") { files.push(f); fromRequirements(full, col, dir, 0, new Set()); continue; }
    const text = readCapped(full, col, f);
    if (text === null) continue;
    files.push(f);
    if (f === "package.json") {
      // With a lockfile, the lockfile says what is installed; package.json only adds what the lockfile lacks.
      const before = col.entries.length;
      fromPackageJson(text, col, f);
      if (jsLock) col.entries.splice(before).forEach((e) => col.entries.push({ ...e, onlyIfMissing: true }));
    } else if (f === "package-lock.json" || f === "npm-shrinkwrap.json") fromPackageLock(text, col, f);
    else if (f === "pnpm-lock.yaml") fromPnpmLock(text, col, f);
    else if (f === "yarn.lock") fromYarnLock(text, col, f);
    else if (f === "bun.lock") fromBunLock(text, col, f);
    else if (f === "poetry.lock") fromTomlLock(text, col, f, "poetry");
    else if (f === "uv.lock") fromTomlLock(text, col, f, "uv");
  }
  if (has("bun.lockb") && !has("bun.lock")) col.notes.push({ file: "bun.lockb", reason: "binary bun lockfile not read; run `bun install --save-text-lockfile` to get bun.lock" });
  // package.json entries already covered by a lockfile are dropped.
  const locked = new Set(col.entries.filter((e) => !e.onlyIfMissing && e.ecosystem === "npm").map((e) => e.name));
  // A locked package is the project's own choice when package.json asks for it and this copy fits what it asks for
  // (another copy of the same name can sit deeper in the tree, for some other package).
  const asked = new Map();
  for (const e of col.entries) if (e.onlyIfMissing && !e.notRegistry) asked.set(e.name, [...(asked.get(e.name) ?? []), e.spec]);
  const own = (e) => e.ecosystem === "npm" && !!e.version && (asked.get(e.name) ?? []).some((spec) => !parseRange(spec ?? "") || satisfies(e.version, spec));
  const entries = col.entries.filter((e) => !e.onlyIfMissing || !locked.has(e.name)).map(({ onlyIfMissing, ...e }) => (own(e) ? { ...e, direct: true } : e));
  return { entries, notes: cleanNotes(col.notes), files };
}

// Notes quote file text (include paths); they are cleaned before anyone prints them.
export function cleanNotes(notes) {
  return notes.map((n) => ({ file: cleanText(n.file, 120), reason: cleanText(n.reason, 200) }));
}

export const _internal = { fromPackageLock, fromPnpmLock, fromYarnLock, fromBunLock, fromTomlLock, fromRequirements, Collector };
