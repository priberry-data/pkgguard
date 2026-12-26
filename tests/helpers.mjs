// Shared test helpers. Importing this module refuses to go on unless scripts/test.mjs set up a throwaway home.
// Fake npm, PyPI and OSV servers listen on 127.0.0.1 only; PKGGUARD_TEST_TRANSPORT points the tool at them.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Cache } from "../src/cache.mjs";

const home = process.env.PKGGUARD_TEST_HOME;
const inHome = (v) => typeof v === "string" && v.startsWith(`${home}${path.sep}`);
if (!home || !path.basename(home).startsWith("pkgguard-test-home-") || process.env.HOME !== home || process.env.USERPROFILE !== home || !inHome(process.env.GIT_CONFIG_GLOBAL) || process.env.GIT_CONFIG_NOSYSTEM !== "1" || !inHome(process.env.XDG_CACHE_HOME) || !inHome(process.env.TMPDIR) || os.homedir() !== home) {
  throw new Error("Run the Package Guard tests with `npm test` (scripts/test.mjs): they need a throwaway HOME, XDG folders and git config.");
}

export const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
export const BIN = path.join(ROOT, "bin", "pkgguard.mjs");
export const tmp = (name = "t") => fs.mkdtempSync(path.join(process.env.TMPDIR, `${name}-`));
export const NOW = Date.parse("2026-12-22T12:00:00Z");
export const daysAgo = (d) => new Date(NOW - d * 86_400_000).toISOString();

export function project(files) {
  const dir = tmp("proj");
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), typeof text === "string" ? text : JSON.stringify(text, null, 2));
  }
  return dir;
}

// An npm package document. versions: { "1.0.0": { time, scripts, deprecated, description } }
export function npmDoc(name, versions, { latest, created } = {}) {
  const vs = Object.keys(versions);
  const doc = { name, "dist-tags": { latest: latest ?? vs[vs.length - 1] }, versions: {}, time: { created: created ?? versions[vs[0]]?.time ?? daysAgo(1000), modified: daysAgo(1) } };
  for (const [v, m] of Object.entries(versions)) {
    doc.versions[v] = { name, version: v, ...(m.scripts ? { scripts: m.scripts } : {}), ...(m.deprecated ? { deprecated: m.deprecated } : {}), ...(m.description ? { description: m.description } : {}) };
    doc.time[v] = m.time ?? daysAgo(400);
  }
  doc.time.modified = Object.entries(doc.time).filter(([k]) => k !== "created" && k !== "modified").map(([, t]) => t).sort().at(-1);
  return doc;
}

// npm's abbreviated document, as sent for Accept: application/vnd.npm.install-v1+json.
export function abbreviate(doc) {
  const versions = {};
  for (const [v, m] of Object.entries(doc.versions)) {
    const s = m.scripts || {};
    versions[v] = { name: m.name, version: v, ...(s.preinstall || s.install || s.postinstall ? { hasInstallScript: true } : {}), ...(m.deprecated ? { deprecated: m.deprecated } : {}) };
  }
  return { name: doc.name, "dist-tags": doc["dist-tags"], modified: doc.time.modified, versions };
}

// A PyPI project document. releases: { "1.0": { time, yanked, reason } }
export function pypiDoc(name, releases, latest) {
  const r = {};
  for (const [v, m] of Object.entries(releases)) r[v] = [{ filename: `${name}-${v}.tar.gz`, upload_time_iso_8601: m.time ?? daysAgo(400), yanked: !!m.yanked, yanked_reason: m.reason ?? null }];
  return { info: { name, version: latest ?? Object.keys(releases).at(-1), yanked: false }, releases: r };
}

function listen(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, "127.0.0.1", () => resolve(s));
  });
}

// npm: { name: doc | 404 | (req,res)=>void }, pypi: { normalizedName: doc }, malware: { "eco:name:version|*": [ids] }
// advisories: { id: OSV record } for GET /v1/vulns/<id>; one that is not listed answers 500, a level that can't be read.
export async function startFakes({ npm = {}, pypi = {}, osv = {}, osvHandler, advisories = {} } = {}) {
  const log = [];
  const send = (res, status, body) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  };
  const npmS = await listen((req, res) => {
    log.push({ host: "registry.npmjs.org", method: req.method, url: req.url, abbreviated: /install-v1/.test(req.headers.accept || "") });
    const name = decodeURIComponent(req.url.slice(1));
    const v = npm[name];
    if (typeof v === "function") return v(req, res);
    if (!v) return send(res, 404, { error: "Not found" });
    const abbr = /application\/vnd\.npm\.install-v1\+json/.test(req.headers.accept || "");
    send(res, 200, abbr && v.versions && v.time ? abbreviate(v) : v);
  });
  const pypiS = await listen((req, res) => {
    log.push({ host: "pypi.org", method: req.method, url: req.url });
    const m = /^\/pypi\/([^/]+)\/json$/.exec(req.url);
    const v = m && pypi[decodeURIComponent(m[1])];
    if (typeof v === "function") return v(req, res);
    if (!v) return send(res, 404, { message: "Not Found" });
    send(res, 200, v);
  });
  const osvS = await listen((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      log.push({ host: "api.osv.dev", method: req.method, url: req.url, body });
      const one = req.method === "GET" && /^\/v1\/vulns\/([^/?]+)$/.exec(req.url);
      if (one) { const d = advisories[decodeURIComponent(one[1])]; return d ? send(res, 200, d) : send(res, 500, {}); }
      if (osvHandler) return osvHandler(req, res, body);
      if (req.method !== "POST" || req.url !== "/v1/querybatch") return send(res, 404, {});
      const q = JSON.parse(body).queries;
      send(res, 200, { results: q.map((x) => {
        const ids = osv[`${x.package.ecosystem}:${x.package.name}:${x.version ?? "*"}`] || []; // exact: "*" only for name-only queries
        return ids.length ? { vulns: ids.map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })) } : {};
      }) });
    });
  });
  const base = (s) => `http://127.0.0.1:${s.address().port}`;
  const transport = { "registry.npmjs.org": base(npmS), "pypi.org": base(pypiS), "api.osv.dev": base(osvS) };
  return {
    log,
    transport,
    transportMap: new Map(Object.entries(transport)),
    env: { PKGGUARD_TEST_TRANSPORT: JSON.stringify(transport) },
    close: () => Promise.all([npmS, pypiS, osvS].map((s) => new Promise((r) => { s.closeAllConnections?.(); s.close(r); }))),
  };
}

export function ctxFor(fakes, { cacheDir = tmp("cache"), offline = false, minAgeDays = 2, now = NOW } = {}) {
  return { now, offline, minAgeDays, cache: new Cache(cacheDir), transport: fakes ? fakes.transportMap : null };
}

// Runs the CLI without blocking this process (the fake servers live here).
export function runCli(args, { cwd = ROOT, env = {} } = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [BIN, ...args], { cwd, env: { ...process.env, ...env }, maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, stdout, stderr });
    });
  });
}

export const BANNED = /\b(safe|secure|guaranteed|certified)\b/i;
