// Known critical holes: their own finding, medium for a package the project asks for, low for one brought in by another, with the version that closes them all.
import test from "node:test";
import assert from "node:assert/strict";
import { checkEntries } from "../src/check.mjs";
import { readProject } from "../src/parsers.mjs";
import { startFakes, ctxFor, npmDoc, pypiDoc, project, runCli, tmp, NOW } from "./helpers.mjs";

const adv = (id, name, ranges, { level = "CRITICAL", aliases = [], withdrawn, summary = `Hole ${id}` } = {}) => ({
  id, summary, aliases, ...(withdrawn ? { withdrawn } : {}), database_specific: { severity: level },
  affected: [{ package: { ecosystem: "npm", name }, ranges: ranges.map(([introduced, fixed]) => ({ type: "SEMVER", events: [{ introduced }, ...(fixed ? [{ fixed }] : [])] })) }],
});
const A = "GHSA-aaaa-aaaa-aaaa", B = "GHSA-bbbb-bbbb-bbbb", C = "GHSA-cccc-cccc-cccc", D = "GHSA-dddd-dddd-dddd";
const fakes = await startFakes({
  npm: { web: npmDoc("web", { "15.2.4": {}, "16.0.1": {}, "14.0.0": {}, "13.0.0": {} }), top: npmDoc("top", { "1.0.0": {} }) },
  pypi: { pylib: pypiDoc("pylib", { "1.0": {} }) },
  osv: { "npm:web:15.2.4": [A, B, C], "npm:web:16.0.1": [B], "npm:web:14.0.0": [D], "npm:web:13.0.0": ["GHSA-zzzz-zzzz-zzzz"], "PyPI:pylib:1.0": ["GHSA-pppp-pppp-pppp", "PYSEC-2026-1"] },
  advisories: {
    [A]: adv(A, "web", [["15.0.0", "15.2.6"]]),
    [B]: adv(B, "web", [["10.0.0", "15.5.28"], ["16.0.0", "16.4.1"]]),
    [C]: adv(C, "web", [["0", "15.9.0"]], { level: "MODERATE" }),
    [D]: adv(D, "web", [["10.0.0", null]]),
    "GHSA-pppp-pppp-pppp": adv("GHSA-pppp-pppp-pppp", "pylib", [], { aliases: ["PYSEC-2026-1"] }),
    "PYSEC-2026-1": adv("PYSEC-2026-1", "pylib", [], { aliases: ["GHSA-pppp-pppp-pppp"] }),
  },
});
test.after(() => fakes.close());
const e = (version, direct = true, name = "web") => ({ ecosystem: "npm", name, version, spec: null, file: "package-lock.json", direct });
const hole = async (entry, ctx = ctxFor(fakes)) => { const r = await checkEntries([entry], ctx); return { r, f: r.findings.find((f) => f.rule === "critical-hole") }; };

test("a direct package with critical holes is medium, with the version that closes all of them", async () => {
  const { r, f } = await hole(e("15.2.4"));
  assert.equal(f.severity, "medium");
  assert.deepEqual(f.advisories, [A, B]);
  assert.equal(f.fixedIn, "15.5.28");
  assert.match(f.reason, /^2 holes rated critical: .*All fixed in 15\.5\.28\. Update it, then build and test\./);
  assert.deepEqual(r.findings.find((x) => x.rule === "other-advisories").advisories, [C]);
});

test("the fix is in the same line as the version you have", async () => assert.equal((await hole(e("16.0.1"))).f.fixedIn, "16.4.1"));

test("a package brought in by another one is low", async () => {
  const { f } = await hole(e("15.2.4", false));
  assert.equal(f.severity, "low");
  assert.match(f.reason, /Another package brings this one in/);
});

test("no fixed version is said, never guessed", async () => {
  const { f } = await hole(e("14.0.0"));
  assert.equal(f.fixedIn, undefined);
  assert.match(f.reason, /doesn't list a fixed version/);
});

test("a level that can't be read is said, and isn't kept", async () => {
  const cacheDir = tmp("cache");
  const { r, f } = await hole(e("13.0.0"), ctxFor(fakes, { cacheDir }));
  assert.equal(f, undefined);
  assert.match(r.findings.find((x) => x.rule === "other-advisories").reason, /could not be read/);
  const n = fakes.log.length;
  await hole(e("13.0.0"), ctxFor(fakes, { cacheDir, now: NOW + 1000 }));
  assert.equal(fakes.log.length, n + 1);
});

test("two ids for one hole count once", async () => {
  const { f } = await hole({ ecosystem: "PyPI", name: "pylib", version: "1.0", spec: null, file: "requirements.txt", direct: true });
  assert.match(f.reason, /^A hole rated critical/);
});

const lock = { lockfileVersion: 3, packages: { "": {}, "node_modules/web": { version: "15.2.4" }, "node_modules/top": { version: "1.0.0" }, "node_modules/top/node_modules/web": { version: "14.0.0" } } };
test("package.json decides which locked copy is your own", () => {
  const { entries } = readProject(project({ "package.json": { dependencies: { web: "^15.0.0", top: "1.0.0" } }, "package-lock.json": lock }));
  assert.deepEqual(entries.filter((x) => x.name === "web").map((x) => [x.version, !!x.direct]).sort(), [["14.0.0", false], ["15.2.4", true]]);
});

test("it blocks nothing by default, --fail-on medium does, and offline gives the same answer", async () => {
  const dir = project({ "package.json": { dependencies: { web: "^15.0.0", top: "1.0.0" } }, "package-lock.json": lock });
  const cache = tmp("cache");
  const args = ["check", dir, "--cache-dir", cache, "--now", new Date(NOW).toISOString()];
  const on = await runCli(args, { env: fakes.env });
  assert.equal(on.code, 0, on.stdout + on.stderr);
  assert.equal((await runCli([...args, "--fail-on", "medium"], { env: fakes.env })).code, 1);
  assert.match(on.stdout, /^MEDIUM {3}npm web@15\.2\.4\n {9}Has a known critical security hole/m);
  assert.match(on.stdout, /^LOW {6}npm web@14\.0\.0/m);
  const off = await runCli([...args, "--offline"], { env: fakes.env });
  assert.equal(off.code, 0);
  assert.match(off.stdout, /All fixed in 15\.5\.28/);
});
