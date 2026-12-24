#!/usr/bin/env node
// Rebuilds src/data/genuine-npm.json and genuine-pypi.json: real packages whose names sit near a popular name.
//   node scripts/genuine-names.mjs <npm names file> <read date, e.g. "25 Dec 2026">
// The npm names file is JSON: an array of names to consider (from lockfiles, npm search). A name is kept only if the
// lookalike rule would flag it, npm counted at least 100,000 downloads last month, it was first published over a year
// ago, it isn't mostly a wrong turn (see wrongTurn), and OSV.dev has no malware advisory for it by name (see below for the most-used names). PyPI: the same test on the 15,000 most-downloaded projects.
import fs from "node:fs";
import { findLookalike } from "../src/typosquat.mjs";

const [, , file, readOn] = process.argv;
if (!file || !readOn) throw new Error("usage: genuine-names.mjs <npm names file> <read date>");
JSON.parse(fs.readFileSync(file, "utf8")).slice(0); // an unreadable names file must stop here, before the lists are emptied
const out = (f, v) => fs.writeFileSync(new URL(`../src/data/${f}`, import.meta.url), JSON.stringify(v, null, 1) + "\n");
// Start from empty lists, or names already kept would no longer look flagged.
if (process.env.GENUINE_EMPTY !== "1") {
  out("genuine-npm.json", { source: "", packages: [] });
  out("genuine-pypi.json", { source: "", packages: [] });
  const { spawnSync } = await import("node:child_process");
  process.exit(spawnSync(process.execPath, [process.argv[1], file, readOn], { stdio: "inherit", env: { ...process.env, GENUINE_EMPTY: "1" } }).status ?? 1);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function json(url, init) {
  for (let i = 0; i < 6; i++) {
    const r = await fetch(url, init);
    if (r.ok) return r.json();
    if (r.status === 404) return null;
    await sleep(3000 * (i + 1));
  }
  throw new Error(`no answer from ${url}`);
}
async function malware(ecosystem, names) {
  const bad = new Set();
  for (let i = 0; i < names.length; i += 500) {
    const part = names.slice(i, i + 500);
    const r = await json("https://api.osv.dev/v1/querybatch", { method: "POST", body: JSON.stringify({ queries: part.map((name) => ({ package: { ecosystem, name } })) }) });
    r.results.forEach((x, k) => (x.vulns ?? []).some((v) => v.id.startsWith("MAL-")) && bad.add(part[k]));
  }
  return bad;
}

const names = [...new Set(JSON.parse(fs.readFileSync(file, "utf8")))].filter((n) => findLookalike("npm", n));
const counts = new Map();
const plain = names.filter((n) => !n.startsWith("@"));
for (let i = 0; i < plain.length; i += 100) {
  const part = plain.slice(i, i + 100);
  const r = await json(`https://api.npmjs.org/downloads/point/last-month/${part.join(",")}`);
  for (const n of part) counts.set(n, (part.length === 1 ? r?.downloads : r?.[n]?.downloads) ?? 0);
}
for (const n of names.filter((n) => n.startsWith("@"))) counts.set(n, (await json(`https://api.npmjs.org/downloads/point/last-month/${n}`))?.downloads ?? 0);
const YEAR = 365 * 86_400_000;
const kept = [];
for (const n of names.filter((n) => counts.get(n) >= 100_000)) {
  const doc = await json(`https://registry.npmjs.org/${n.replace("/", "%2f")}`);
  const created = Date.parse(doc?.time?.created);
  // A real package can still be mostly a wrong turn: one that says it catches a typo, or a small one that is a popular
  // name with other separators or without its scope. Those keep the warning.
  const words = /\btypo|misspel|\bsquat|placeholder|reserved name/i.test(doc?.description ?? "");
  const wrongTurn = words || (counts.get(n) < 1_000_000 && ["separators", "scope"].includes(findLookalike("npm", n)?.kind));
  if (Number.isFinite(created) && Date.now() - created > YEAR && !wrongTurn) kept.push(n);
}
// A widely used package can have one hijacked version on record (color, September 2025). The name is still genuine, and
// the malware check still stops that version, so an advisory only counts against names below 10 million downloads.
const badNpm = await malware("npm", kept.filter((n) => counts.get(n) < 10_000_000));
const npm = kept.filter((n) => !badNpm.has(n)).sort((a, b) => counts.get(b) - counts.get(a));
out("genuine-npm.json", { source: `Real npm packages with a name near one in popular-npm.json. Candidates from npm's own search and from the lockfiles of public apps; kept only if npm counted at least 100,000 downloads in the last month (https://api.npmjs.org), the package is over a year old, and OSV.dev has no malware advisory under its name (names above 10 million downloads are kept either way: one hijacked version doesn't make the name a fake). Read on ${readOn}. Not a complete list.`, packages: npm });

const top = await json("https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json");
const near = top.rows.map((r) => r.project).filter((n) => findLookalike("PyPI", n));
const badPy = await malware("PyPI", near);
out("genuine-pypi.json", { source: `Projects among the ${top.rows.length.toLocaleString("en")} most-downloaded on PyPI with a name near one in popular-pypi.json, from Hugo van Kemenade's top-pypi-packages (https://hugovk.dev/top-pypi-packages/), file dated ${top.last_update}; kept only if OSV.dev has no malware advisory under the name.`, packages: near.filter((n) => !badPy.has(n)) });
console.log(`npm: ${names.length} flagged names, ${npm.length} kept. Left out for malware advisories: ${[...badNpm].join(", ") || "none"}. PyPI: ${near.length} flagged, ${near.length - badPy.size} kept; left out: ${[...badPy].join(", ") || "none"}.`);
const low = names.filter((n) => counts.get(n) < 100_000);
console.log(`Below 100,000 a month: ${low.length}, such as ${low.slice(0, 12).join(", ")}`);
