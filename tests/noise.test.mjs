// 25 Dec 2026: 76 public apps were checked with 0.1.0. Every one got at least four MEDIUM warnings about packages that
// are fine (picomatch "looks like" micromatch, esbuild runs an install script), and apps built on Lovable had up to 430
// of 431 packages skipped because their lockfile names Lovable's copy of npm.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { startFakes, ctxFor, npmDoc, daysAgo, project, NOW } from "./helpers.mjs";
import { checkEntries, scriptHistory } from "../src/check.mjs";
import { findLookalike, isPopular, GENUINE_SOURCES } from "../src/typosquat.mjs";
import { readProject } from "../src/parsers.mjs";
import { toText, toJson } from "../src/report.mjs";
import fs from "node:fs";

test("genuine packages are not lookalikes; names near a popular one still are", () => {
  for (const n of ["picomatch", "recharts", "safer-buffer", "object.assign", "leven", "color", "motion"]) assert.equal(findLookalike("npm", n), null, n);
  for (const n of ["pyinstaller", "ujson", "markdown2", "frozendict"]) assert.equal(findLookalike("PyPI", n), null, n);
  for (const [n, t] of [["braceexpansion", "brace-expansion"], ["micromatchh", "micromatch"], ["reacct", "react"], ["expresss", "express"], ["lodahs", "lodash"], ["Picomatch", "micromatch"], ["echrats", "echarts"]]) assert.equal(findLookalike("npm", n)?.target, t, n);
  assert.equal(findLookalike("PyPI", "requets")?.target, "requests");
});

test("the genuine lists hold no popular name twice, only names the rule would flag, and say where they came from", () => {
  for (const [eco, f] of [["npm", "genuine-npm.json"], ["PyPI", "genuine-pypi.json"]]) {
    const { packages } = JSON.parse(fs.readFileSync(new URL(`../src/data/${f}`, import.meta.url), "utf8"));
    assert.ok(packages.length > 30);
    assert.equal(new Set(packages).size, packages.length);
    for (const n of packages) assert.equal(isPopular(eco, n), false, n);
    assert.match(GENUINE_SOURCES[eco], /https:\/\//);
  }
});

test("a real package that mostly catches typos keeps the warning", () => {
  for (const n of ["browserlist", "fs.extra", "playwright-test"]) assert.ok(findLookalike("npm", n), n);
  for (const n of ["@aws-sdk/client-sso", "less-loader", "babel-core", "aws-cdk"]) assert.equal(findLookalike("npm", n), null, n);
});

const versions = (o) => Object.fromEntries(Object.entries(o).map(([v, s]) => [v, { scripts: s ? ["postinstall"] : [] }]));
test("install scripts are judged by the releases before", () => {
  assert.equal(scriptHistory("1.4.0", versions({ "1.0.0": 1, "1.1.0": 1, "1.2.0": 1, "1.3.0": 1, "1.4.0": 1 })), "usual");
  assert.equal(scriptHistory("1.4.0", versions({ "1.0.0": 0, "1.1.0": 0, "1.2.0": 0, "1.3.0": 0, "1.4.0": 1 })), "new");
  // Two hijacked releases in a row: the first doesn't make the second normal.
  assert.equal(scriptHistory("1.4.1", versions({ "1.0.0": 0, "1.1.0": 0, "1.2.0": 0, "1.3.0": 0, "1.4.0": 1, "1.4.1": 1 })), "some");
  // Later releases say nothing about this one.
  assert.equal(scriptHistory("1.0.0", versions({ "1.0.0": 1, "2.0.0": 1, "3.0.0": 1, "4.0.0": 1 })), "some");
  assert.equal(scriptHistory("1.2.0", versions({ "1.0.0": 1, "1.1.0": 1, "1.2.0": 1 })), "some", "two releases are too few to call it usual");
});

const MIRROR = "https://europe-west4-npm.pkg.dev/lovable-core-prod/sandbox-npm-cache";
const lock = (entries) => JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries(entries.map(([n, resolved]) => [`node_modules/${n}`, { version: "1.0.0", resolved }])) });
test("Lovable's copy of npm is npm; any other registry is still left alone", () => {
  const e = readProject(project({ "package-lock.json": lock([["left-pad", `${MIRROR}/left-pad/-/left-pad-1.0.0.tgz`], ["ours", "https://npm.example.com/ours/-/ours-1.0.0.tgz"], ["near", "https://europe-west4-npm.pkg.dev/someone-else/sandbox-npm-cache/near/-/near-1.0.0.tgz"], ["fake", "https://europe-west4-npm.pkg.dev.example.com/lovable-core-prod/sandbox-npm-cache/fake/-/fake-1.0.0.tgz"]]) })).entries;
  assert.deepEqual(e.map((x) => [x.name, x.version, !!x.notRegistry]), [["left-pad", "1.0.0", false], ["ours", null, true], ["near", null, true], ["fake", null, true]]);
});

test("the report: nothing checked is never a bare 'No findings', and long LOW lists print once", () => {
  const nc = (name) => ({ kind: "not-registry", ecosystem: "npm", name, version: null, spec: null, files: ["bun.lock"], reason: "from another registry" });
  const none = toText({ packages: 3, findings: [], notChecked: [nc("a"), nc("b")], nothingFound: 1 }, { title: "t" });
  assert.match(none, /No findings in what could be checked\. Not checked: 2 of 3 packages/);
  const low = (i, rule = "other-advisories") => ({ rule, severity: "low", ecosystem: "npm", name: `p${i}`, version: "1.0.0", files: ["package-lock.json"], reason: "r" });
  const result = { packages: 20, findings: Array.from({ length: 12 }, (_, i) => low(i)).concat([low(90, "deprecated")]), notChecked: [], nothingFound: 7 };
  const text = toText(result, { title: "t" });
  assert.equal(text.match(/\[other-advisories\]/g).length, 1);
  assert.match(text, /12 packages: .*\n.*npm audit.*\n.*npm p0@1\.0\.0, .* and 4 more \(--json lists all\)/);
  assert.match(text, /LOW {6}npm p90@1\.0\.0/);
  assert.match(text, /Findings: 13 low/);
  assert.equal(JSON.parse(toJson(result, {})).findings.length, 13);
});
