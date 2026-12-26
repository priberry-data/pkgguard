import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { startFakes, ctxFor, npmDoc, pypiDoc, abbreviate, daysAgo, project, runCli, tmp, NOW, BANNED } from "./helpers.mjs";
import { checkEntries } from "../src/check.mjs";
import { readProject } from "../src/parsers.mjs";

const NPM = {
  "evil-pkg": npmDoc("evil-pkg", { "1.0.0": {} }),
  "crossenv": npmDoc("crossenv", { "6.1.1": {}, "0.0.1-security": { description: "security holding package" } }, { latest: "0.0.1-security" }),
  "fresh-lib": npmDoc("fresh-lib", { "1.0.0": {}, "1.1.0": { time: daysAgo(0.5) } }),
  "expresss": npmDoc("expresss", { "1.0.0": { time: daysAgo(20) } }, { created: daysAgo(20) }),
  "builder": npmDoc("builder", { "2.0.0": { scripts: { postinstall: "node build.js", test: "x" } } }),
  "old-lib": npmDoc("old-lib", { "1.0.0": { deprecated: "use new-lib \u202einstead\u202c" } }),
  "hijacked": npmDoc("hijacked", { "3.0.0": { deprecated: "This version was compromised; upgrade to 3.0.1" }, "3.0.1": {} }),
  "lodash": npmDoc("lodash", { "4.17.21": {} }),
  "huge": (req, res) => {
    if (req.url === "/huge" && /install-v1/.test(req.headers.accept || "")) {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ name: "huge", "dist-tags": { latest: "1.0.0" }, modified: daysAgo(0.1), versions: { "1.0.0": { hasInstallScript: true } } }));
    }
    if (req.url === "/huge") { res.writeHead(200, { "content-length": String(200 * 1024 * 1024) }); return res.end(); }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ name: "huge", version: "1.0.0", scripts: { install: "x" } }));
  },
  "huge/1.0.0": { name: "huge", version: "1.0.0", scripts: { install: "x" } },
};
const PYPI = {
  "requests": pypiDoc("requests", { "2.31.0": {} }),
  "badpy": pypiDoc("badpy", { "1.0": { yanked: true, reason: "Malicious code was uploaded with a stolen token" }, "1.1": {} }),
  "oldpy": pypiDoc("oldpy", { "1.0": { yanked: true, reason: "broken build" } }),
};
const OSV = { "npm:evil-pkg:1.0.0": ["MAL-2026-0001"], "PyPI:gone-malware:*": ["MAL-2025-9999"], "npm:lodash:4.17.99": ["MAL-2026-0002"], "PyPI:requests:2.99.0": ["MAL-2026-0003"], "npm:lodash:4.17.21": ["GHSA-xxxx-yyyy-zzzz"] };

let fakes;
before(async () => { fakes = await startFakes({ npm: NPM, pypi: PYPI, osv: OSV }); });
after(async () => { await fakes.close(); });

const npmE = (name, version, extra = {}) => ({ ecosystem: "npm", name, version, spec: null, file: "package-lock.json", installScript: false, notRegistry: null, ...extra });
const pyE = (name, version, extra = {}) => ({ ecosystem: "PyPI", name, version, spec: null, file: "requirements.txt", installScript: false, notRegistry: null, ...extra });
const rules = (r, name) => r.findings.filter((f) => f.name === name).map((f) => f.rule).sort();

test("each finding type", async () => {
  const r = await checkEntries([
    npmE("evil-pkg", "1.0.0"),
    npmE("crossenv", "6.1.1"),
    npmE("made-up-helper-zz", "1.0.0"),
    npmE("fresh-lib", "1.1.0"),
    npmE("expresss", "1.0.0"),
    npmE("builder", "2.0.0"),
    npmE("old-lib", "1.0.0"),
    npmE("hijacked", "3.0.0"),
    npmE("lodash", "4.17.21"),
    npmE("lodash", "9.9.9"),
    npmE("l\u043edash", "1.0.0"),
    pyE("requests", "2.31.0"),
    pyE("reqeusts", null, { spec: "" }),
    pyE("badpy", "1.0"),
    pyE("oldpy", "1.0"),
    pyE("gone-malware", "0.1"),
  ], ctxFor(fakes));
  assert.deepEqual(rules(r, "evil-pkg"), ["known-malware"]);
  assert.deepEqual(rules(r, "crossenv"), ["removed-as-malware"]);
  assert.equal(r.findings.find((f) => f.name === "crossenv").alternative, "cross-env");
  assert.deepEqual(rules(r, "made-up-helper-zz"), ["not-found"]);
  assert.deepEqual(rules(r, "fresh-lib"), ["too-new"]);
  assert.match(r.findings.find((f) => f.rule === "too-new").reason, /12 hours ago/);
  const look = r.findings.find((f) => f.name === "expresss");
  assert.deepEqual([look.rule, look.severity, look.alternative], ["lookalike-name", "high", "express"]);
  assert.deepEqual(rules(r, "builder"), ["install-script"]);
  assert.deepEqual(rules(r, "old-lib"), ["deprecated"]);
  assert.doesNotMatch(r.findings.find((f) => f.name === "old-lib").reason, /[\u202e\u202c]/);
  assert.deepEqual(rules(r, "hijacked"), ["compromise-notice"]);
  assert.deepEqual(r.findings.filter((f) => f.name === "lodash").map((f) => [f.version, f.rule]).sort(), [["4.17.21", "other-advisories"], ["9.9.9", "version-not-found"]]);
  const bad = r.findings.find((f) => f.name === "l\u043edash");
  assert.deepEqual([bad.rule, bad.alternative], ["bad-name", "lodash"]);
  assert.deepEqual(rules(r, "requests"), []);
  assert.deepEqual(rules(r, "reqeusts"), ["not-found"]);
  assert.equal(r.findings.find((f) => f.name === "reqeusts").alternative, "requests");
  assert.deepEqual(rules(r, "badpy"), ["compromise-notice"]);
  assert.deepEqual(rules(r, "oldpy"), ["deprecated"]);
  assert.deepEqual(rules(r, "gone-malware"), ["known-malware", "not-found"]);
  // Ranked: critical first, then high, medium, low.
  const order = r.findings.map((f) => ["critical", "high", "medium", "low"].indexOf(f.severity));
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.equal(r.nothingFound, 1); // requests
  // The bad name never went to any server.
  assert.ok(!fakes.log.some((l) => decodeURIComponent(l.url + (l.body || "")).includes("l\u043edash")));
});

test("a package document over the size cap falls back to the version document; the age is not checked", async () => {
  const r = await checkEntries([npmE("huge", "1.0.0")], ctxFor(fakes));
  assert.deepEqual(rules(r, "huge"), ["install-script"]);
  assert.match(r.notChecked[0].reason, /too large to read the publish time/);
  assert.equal(r.notChecked[0].kind, "partial");
});

test("ranges in package.json resolve to the version npm would pick", async () => {
  const r = await checkEntries([npmE("fresh-lib", null, { spec: "^1.0.0", file: "package.json" })], ctxFor(fakes));
  const f = r.findings.find((x) => x.rule === "too-new");
  assert.equal(f.version, "1.1.0");
  assert.match(f.reason, /latest tag fits the range/);
});

test("not-registry entries and failed lookups are 'not checked', never 'nothing found'", async () => {
  const dead = await startFakes({ npm: { boom: (req, res) => { res.writeHead(503); res.end(); } } });
  try {
    const r = await checkEntries([npmE("boom", "1.0.0"), npmE("local", null, { notRegistry: "local path" })], ctxFor(dead));
    assert.equal(r.nothingFound, 0);
    assert.deepEqual(r.notChecked.map((n) => [n.name, n.kind]).sort(), [["boom", "failed"], ["local", "not-registry"]]);
    assert.ok(!dead.log.some((l) => l.url.includes("local")));
  } finally {
    await dead.close();
  }
});

test("offline: cached data gives the same result; nothing cached means not checked and no network", async () => {
  const cacheDir = tmp("cache");
  const entries = [npmE("evil-pkg", "1.0.0"), npmE("fresh-lib", "1.1.0"), pyE("requests", "2.31.0")];
  const online = await checkEntries(entries, ctxFor(fakes, { cacheDir }));
  const before = fakes.log.length;
  const offline = await checkEntries(entries, ctxFor(null, { cacheDir, offline: true, now: NOW }));
  assert.equal(fakes.log.length, before);
  assert.deepEqual(offline, online);
  const empty = await checkEntries(entries, ctxFor(null, { cacheDir: tmp("empty"), offline: true }));
  assert.equal(empty.findings.length, 0);
  assert.equal(empty.notChecked.length, 3);
  assert.ok(empty.notChecked.every((n) => n.reason === "offline and not in the cache" && n.kind === "failed"));
});

test("the cache expires: a stale entry is fetched again online", async () => {
  const cacheDir = tmp("cache");
  await checkEntries([npmE("lodash", "4.17.21")], ctxFor(fakes, { cacheDir }));
  const calls = () => fakes.log.filter((l) => !l.url.startsWith("/v1/vulns/")).length;
  const n = calls();
  await checkEntries([npmE("lodash", "4.17.21")], ctxFor(fakes, { cacheDir, now: NOW + 60_000 }));
  assert.equal(calls(), n, "fresh cache: no requests");
  await checkEntries([npmE("lodash", "4.17.21")], ctxFor(fakes, { cacheDir, now: NOW + 2 * 3600_000 }));
  const after2h = fakes.log.filter((l) => !l.url.startsWith("/v1/vulns/")).slice(n);
  assert.deepEqual(after2h.map((l) => l.host), ["api.osv.dev"], "after 2 hours: OSV again (1-hour TTL), registry from the cache (6 hours)");
  await checkEntries([npmE("lodash", "4.17.21")], ctxFor(fakes, { cacheDir, now: NOW + 7 * 3600_000 }));
  assert.ok(fakes.log.slice(n + after2h.length).some((l) => l.host === "registry.npmjs.org"), "after 7 hours: registry again");
});

test("CLI check: text, JSON and SARIF are deterministic and avoid the banned words", async () => {
  const dir = project({ "package-lock.json": { lockfileVersion: 3, packages: { "": {}, "node_modules/evil-pkg": { version: "1.0.0" }, "node_modules/expresss": { version: "1.0.0" }, "node_modules/lodash": { version: "4.17.21" } } }, "requirements.txt": "requests==2.31.0\n" });
  const cacheDir = tmp("cache");
  const env = { ...fakes.env, PKGGUARD_CACHE_DIR: cacheDir };
  const args = ["check", dir, "--now", new Date(NOW).toISOString()];
  const text1 = await runCli(args, { env });
  const text2 = await runCli(args, { env });
  assert.equal(text1.code, 1);
  assert.equal(text1.stdout, text2.stdout);
  assert.match(text1.stdout, /^CRITICAL npm evil-pkg@1\.0\.0$/m);
  assert.match(text1.stdout, /Instead: express/);
  assert.match(text1.stdout, /Test transport on/);
  const json = await runCli([...args, "--json"], { env });
  const j = JSON.parse(json.stdout);
  assert.deepEqual([j.tool, j.schemaVersion, j.packages, j.nothingFound], ["pkgguard", 1, 4, 1]);
  assert.equal(j.findings[0].rule, "known-malware");
  const sarif = JSON.parse((await runCli([...args, "--sarif"], { env })).stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].ruleId, "known-malware");
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "package-lock.json");
  const help = await runCli(["--help"]);
  const setup = await runCli(["setup"]);
  for (const out of [text1.stdout, json.stdout, JSON.stringify(sarif), help.stdout, setup.stdout]) assert.doesNotMatch(out, BANNED);
  assert.doesNotMatch(text1.stdout + json.stdout, /\bclean\b/i);
  // Offline from the same cache: same findings.
  const off = JSON.parse((await runCli([...args, "--json", "--offline"], { env: { PKGGUARD_CACHE_DIR: cacheDir } })).stdout);
  assert.deepEqual(off.findings, j.findings);
});

test("CLI check: --fail-on, --min-age and an empty folder", async () => {
  const dir = project({ "package-lock.json": { lockfileVersion: 3, packages: { "": {}, "node_modules/fresh-lib": { version: "1.1.0" } } } });
  const env = { ...fakes.env, PKGGUARD_CACHE_DIR: tmp("cache") };
  const now = ["--now", new Date(NOW).toISOString()];
  assert.equal((await runCli(["check", dir, ...now], { env })).code, 1);
  assert.equal((await runCli(["check", dir, ...now, "--fail-on", "critical"], { env })).code, 0);
  assert.equal((await runCli(["check", dir, ...now, "--min-age", "0.25"], { env })).code, 0);
  const empty = await runCli(["check", tmp("empty"), "--offline"], { env });
  assert.equal(empty.code, 3);
  assert.match(empty.stdout, /Nothing was checked\./);
  assert.doesNotMatch(empty.stdout, /No findings/);
  assert.equal((await runCli(["check", tmp("empty2"), "--offline", "--allow-unchecked"], { env })).code, 0);
  assert.match(empty.stdout, /no package\.json, lockfile/);
  assert.equal((await runCli(["check", "--fail-on", "nope"], { env })).code, 2);
  assert.equal((await runCli(["check", dir], { env: { ...env, PKGGUARD_TEST_TRANSPORT: '{"pypi.org":"http://10.1.1.1"}' } })).code, 2);
});

test("CLI check: a folder that doesn't exist, a file, or a package name is an error, never a clean result", async () => {
  const dir = project({ "package.json": {} });
  for (const target of [`${dir}-mistyped`, `${dir}/package.json`]) {
    const r = await runCli(["check", target, "--offline", "--allow-unchecked"], { env: fakes.env });
    assert.equal(r.code, 2, target);
    assert.equal(r.stdout, "");
  }
  const names = await runCli(["check", "react", "lodash"], { env: fakes.env });
  assert.equal(names.code, 2);
  assert.match(names.stderr, /wrap --dry-run npm install/);
});

test("readProject + check on a real-looking folder never sends non-registry names", async () => {
  const dir = project({ "package.json": { dependencies: { "corp-secret-lib": "file:../corp", "lodash": "^4.17.0" } }, "requirements.txt": "--index-url https://pypi.corp.example/simple\ncorp-internal==1.0\n" });
  const n = fakes.log.length;
  const r = await checkEntries(readProject(dir).entries, ctxFor(fakes));
  const sent = fakes.log.slice(n).map((l) => l.url + (l.body || "")).join("\n");
  assert.doesNotMatch(sent, /corp-secret-lib|corp-internal/);
  assert.equal(r.notChecked.length, 2);
  assert.ok(fs.existsSync(dir));
});

test("an exact version the registry has pulled is still looked up as malware", async () => {
  // Hijacked releases are taken off the registry within hours; a project that pins one is exactly who needs telling.
  for (const [e, spec] of [["npm", "4.17.99"], ["npm", "=4.17.99"], ["npm", "v4.17.99"], ["PyPI", "==2.99.0"]]) {
    const it = e === "npm" ? npmE("lodash", null, { spec, file: "package.json" }) : pyE("requests", null, { spec });
    const r = await checkEntries([it], ctxFor(fakes));
    assert.deepEqual(rules(r, it.name), ["known-malware", "version-not-found"], spec);
    assert.equal(r.findings[0].version, spec.replace(/^[=v]+/, ""));
    assert.equal(r.notChecked.length, 0);
  }
  const range = await checkEntries([npmE("lodash", null, { spec: "^9.0.0", file: "package.json" }), pyE("requests", null, { spec: "==9.*" })], ctxFor(fakes));
  assert.equal(range.findings.length, 0);
  assert.equal(range.notChecked.length, 2);
});

test("a package gone from the registry is looked up in OSV by name, with no version", async () => {
  const n = fakes.log.length;
  const r = await checkEntries([pyE("gone-malware", "0.1")], ctxFor(fakes));
  assert.deepEqual(rules(r, "gone-malware"), ["known-malware", "not-found"]);
  const sent = JSON.parse(fakes.log.slice(n).find((l) => l.host === "api.osv.dev").body).queries;
  assert.deepEqual(sent, [{ package: { name: "gone-malware", ecosystem: "PyPI" } }]);
});

test("OSV paging: next_page_token is followed; endless paging is 'not checked'", async () => {
  const paged = await startFakes({
    npm: { "pg-lib": npmDoc("pg-lib", { "1.0.0": {} }) },
    osvHandler: (req, res, body) => {
      const q = JSON.parse(body).queries;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ results: q.map((x) => (x.page_token ? { vulns: [{ id: "MAL-2026-0042" }] } : { vulns: [{ id: "GHSA-aaaa-bbbb-cccc" }], next_page_token: "p2" })) }));
    },
  });
  const endless = await startFakes({
    npm: { "pg-lib": npmDoc("pg-lib", { "1.0.0": {} }) },
    osvHandler: (req, res, body) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ results: JSON.parse(body).queries.map(() => ({ vulns: [], next_page_token: "again" })) }));
    },
  });
  try {
    const r = await checkEntries([npmE("pg-lib", "1.0.0")], ctxFor(paged));
    assert.deepEqual(rules(r, "pg-lib"), ["known-malware", "other-advisories"]);
    const second = paged.log.filter((l) => l.host === "api.osv.dev")[1];
    assert.equal(JSON.parse(second.body).queries[0].page_token, "p2");
    const e = await checkEntries([npmE("pg-lib", "1.0.0")], ctxFor(endless));
    assert.equal(e.nothingFound, 0);
    assert.match(e.notChecked[0].reason, /malware check not done: OSV had more than 10 pages/);
  } finally {
    await paged.close();
    await endless.close();
  }
});

test("text from files and registries is cleaned before it is printed", async () => {
  const { toText } = await import("../src/report.mjs");
  const dir = project({
    "requirements.txt": "-r ../\u001b[31mevil\u202e.txt\n",
    "yarn.lock": '"x@\u001b]0;pwn\u0007:1":\n  version "1.0.0"\n  resolution: "x@\u001b]0;pwn\u0007\u202e:1"\n',
  });
  const p = readProject(dir);
  const r = await checkEntries(p.entries, ctxFor(fakes));
  const out = toText({ ...r, notes: p.notes }, { title: "t" });
  assert.match(out, /Not checked:/);
  assert.match(out, /Note: requirements\.txt/);
  assert.doesNotMatch(out, /[\u001b\u0007\u202e]/);
});

test("check exits 3 when lookups failed and nothing else was found, unless --allow-unchecked", async () => {
  const dir = project({ "requirements.txt": "requests==2.31.0\n" });
  const env = { PKGGUARD_CACHE_DIR: tmp("empty") };
  assert.equal((await runCli(["check", dir, "--offline"], { env })).code, 3);
  assert.equal((await runCli(["check", dir, "--offline", "--allow-unchecked"], { env })).code, 0);
});

test("the cache folder follows each platform's convention", async () => {
  const { defaultCacheDir } = await import("../src/cache.mjs");
  assert.equal(defaultCacheDir({ LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local" }, "win32", "C:\\Users\\me"), "C:\\Users\\me\\AppData\\Local\\pkgguard\\Cache");
  assert.equal(defaultCacheDir({}, "win32", "C:\\Users\\me"), "C:\\Users\\me\\AppData\\Local\\pkgguard\\Cache");
  assert.equal(defaultCacheDir({}, "darwin", "/Users/me"), "/Users/me/Library/Caches/pkgguard");
  assert.equal(defaultCacheDir({ XDG_CACHE_HOME: "/x" }, "linux", "/home/me"), "/x/pkgguard");
  assert.equal(defaultCacheDir({}, "linux", "/home/me"), "/home/me/.cache/pkgguard");
  assert.equal(defaultCacheDir({ PKGGUARD_CACHE_DIR: "/c" }, "linux", "/home/me"), "/c");
});

test("npm: the short document is enough for quiet packages; the full one is read only when needed", async () => {
  const n = fakes.log.length;
  const r = await checkEntries([npmE("builder", "2.0.0"), npmE("fresh-lib", "1.1.0"), npmE("expresss", "1.0.0"), npmE("crossenv", "6.1.1")], ctxFor(fakes, { cacheDir: tmp("c") }));
  const reqs = fakes.log.slice(n).filter((l) => l.host === "registry.npmjs.org");
  const full = reqs.filter((l) => !l.abbreviated).map((l) => decodeURIComponent(l.url.slice(1))).sort();
  // builder: quiet for 400 days -> short document only. fresh-lib: changed 12 hours ago. expresss: lookalike.
  // crossenv: latest ends in -security.
  assert.deepEqual(full, ["crossenv", "expresss", "fresh-lib"]);
  assert.equal(reqs.filter((l) => l.abbreviated).length, 4);
  assert.match(r.findings.find((f) => f.name === "builder").reason, /an install script \(preinstall, install or postinstall\)/);
  assert.deepEqual(rules(r, "fresh-lib"), ["too-new"]);
  assert.equal(r.notChecked.length, 0);
});

test("a cached summary older than the locked version is fetched again, not reported as a missing version", async () => {
  let version = "1.0.0";
  const docs = () => npmDoc("moving", version === "1.0.0" ? { "1.0.0": {} } : { "1.0.0": {}, "1.1.0": { time: daysAgo(10) } });
  const srv = await startFakes({ npm: { moving: (req, res) => {
    const d = docs();
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(/install-v1/.test(req.headers.accept || "") ? abbreviate(d) : d));
  } } });
  try {
    const cacheDir = tmp("c");
    await checkEntries([npmE("moving", "1.0.0")], ctxFor(srv, { cacheDir }));
    version = "1.1.0";
    const r = await checkEntries([npmE("moving", "1.1.0")], ctxFor(srv, { cacheDir, now: NOW + 60_000 }));
    assert.deepEqual(r.findings, []);
    assert.equal(r.nothingFound, 1);
  } finally {
    await srv.close();
  }
});

test("installs without a pinned version use a cache at most 10 minutes old, so a new release is seen", async () => {
  let fresh = false;
  const srv = await startFakes({ npm: { rel: (req, res) => {
    const d = npmDoc("rel", fresh ? { "1.0.0": {}, "1.1.0": { time: new Date(NOW + 20 * 60_000).toISOString() } } : { "1.0.0": {} });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(/install-v1/.test(req.headers.accept || "") ? abbreviate(d) : d));
  } } });
  try {
    const cacheDir = tmp("c");
    const e = [npmE("rel", null, { spec: "latest", file: "(command)" })];
    assert.deepEqual((await checkEntries(e, ctxFor(srv, { cacheDir }))).findings, []);
    fresh = true;
    const later = await checkEntries(e, ctxFor(srv, { cacheDir, now: NOW + 30 * 60_000 }));
    assert.deepEqual(later.findings.map((f) => [f.rule, f.version]), [["too-new", "1.1.0"]]);
  } finally {
    await srv.close();
  }
});

test("when the full npm document can't be read, the age check is a failed check (it blocks wrap)", async () => {
  const d = npmDoc("flaky", { "1.0.0": { time: daysAgo(0.2) } });
  const srv = await startFakes({ npm: { flaky: (req, res) => {
    if (/install-v1/.test(req.headers.accept || "")) { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify(abbreviate(d))); }
    res.writeHead(503); res.end();
  } } });
  try {
    const r = await checkEntries([npmE("flaky", "1.0.0")], ctxFor(srv));
    assert.deepEqual(r.notChecked.map((n) => [n.kind, n.reason]), [["failed", "age check not done: the full registry document could not be read (registry.npmjs.org answered 503)"]]);
    assert.equal(r.nothingFound, 0);
  } finally {
    await srv.close();
  }
});

test("when even the short npm document is over the cap, the version's own document is used", async () => {
  const srv = await startFakes({ npm: {
    giant: (req, res) => { res.writeHead(200, { "content-length": String(100 * 1024 * 1024) }); res.end(); },
    "giant/2.0.0": { name: "giant", version: "2.0.0", scripts: { postinstall: "x" } },
  } });
  try {
    const r = await checkEntries([npmE("giant", "2.0.0")], ctxFor(srv));
    assert.deepEqual(rules(r, "giant"), ["install-script"]);
    assert.deepEqual(r.notChecked.map((n) => n.kind), ["partial"]);
    assert.equal(srv.log.filter((l) => l.url === "/giant").length, 1, "the full document is not tried after the short one was too big");
  } finally {
    await srv.close();
  }
});

test("alone in a project folder it checks that folder; anywhere else it prints the help", async () => {
  const dir = project({ "package.json": JSON.stringify({ dependencies: { "evil-pkg": "1.0.0" } }) });
  const env = { ...fakes.env, PKGGUARD_CACHE_DIR: tmp() };
  const bare = await runCli([], { cwd: dir, env });
  const full = await runCli(["check", "."], { cwd: dir, env });
  assert.equal(bare.code, 1);
  assert.equal(bare.stdout, full.stdout);
  const empty = await runCli([], { cwd: tmp(), env });
  assert.equal(empty.code, 2);
  assert.match(empty.stdout, /Usage:/);
  const typo = await runCli(["./my-app"], { cwd: dir, env });
  assert.equal(typo.code, 2);
  assert.match(typo.stderr, /To check a folder: pkgguard check \.\/my-app/);
});
