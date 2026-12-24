// Lookalike names: a package whose name is one or two edits from a popular one, the same after swapping lookalike
// characters, the same without - _ . separators, or a popular scoped name under a slightly different scope.
// The popular lists and where they came from are in src/data/.
import fs from "node:fs";
import { canonicalName, cmp } from "./names.mjs";

const load = (f) => JSON.parse(fs.readFileSync(new URL(`./data/${f}`, import.meta.url), "utf8"));
const RAW = { npm: load("popular-npm.json"), PyPI: load("popular-pypi.json") };
export const POPULAR_SOURCES = { npm: RAW.npm.source, PyPI: RAW.PyPI.source };

const LISTS = {};
for (const eco of ["npm", "PyPI"]) {
  const names = RAW[eco].packages.map((n) => canonicalName(eco, n));
  LISTS[eco] = { names, rank: new Map(names.map((n, i) => [n, i])) };
}

// Real, much-used packages whose names happen to sit near a popular one (picomatch and micromatch, recharts and
// echarts). They are never called lookalikes. They are not popular names themselves: a name near one of these is not
// flagged because of it.
const GENUINE = { npm: load("genuine-npm.json"), PyPI: load("genuine-pypi.json") };
export const GENUINE_SOURCES = { npm: GENUINE.npm.source, PyPI: GENUINE.PyPI.source };
const GENUINE_NAMES = { npm: new Set(GENUINE.npm.packages), PyPI: new Set(GENUINE.PyPI.packages.map((n) => canonicalName("PyPI", n))) };

export function isPopular(ecosystem, name) {
  return LISTS[ecosystem].rank.has(canonicalName(ecosystem, name));
}

// Damerau-Levenshtein (adjacent swaps count as one), stopping early once the distance passes `max`.
export function editDistance(a, b, max = 2) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const n = a.length, m = b.length;
  let prev2 = null, prev = Array.from({ length: m + 1 }, (_, j) => j);
  for (let i = 1; i <= n; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= m; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (prev2 && i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur.push(v);
      rowMin = Math.min(rowMin, v);
    }
    if (rowMin > max) return max + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[m];
}

// Characters that look alike, mapped to one plain letter. Covers common Cyrillic and Greek letters, digits used as
// letters, and the "rn" / "vv" pairs.
const CONFUSABLE = new Map(Object.entries({
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
  "Α": "a", "Β": "b", "Ε": "e", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Χ": "x", "Υ": "y", "Ζ": "z",
  "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "υ": "u", "χ": "x",
  "0": "o", "1": "l", "3": "e", "5": "s", "|": "l", "ı": "i", "ł": "l", "ø": "o",
}));

export function skeleton(s) {
  let out = "";
  for (const ch of s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase()) out += CONFUSABLE.get(ch) ?? ch;
  return out.replace(/rn/g, "m").replace(/vv/g, "w").replace(/[il]/g, "l");
}

const bare = (s) => s.replace(/[-_.]/g, "");
const split = (name) => {
  const m = /^@([^/]+)\/(.+)$/.exec(name);
  return m ? { scope: m[1], base: m[2] } : { scope: null, base: name };
};
const maxEdits = (len) => (len >= 8 ? 2 : len >= 4 ? 1 : 0);

// Returns { target, kind, distance } for the closest popular name, or null. kind: edit | lookalike | separators | scope.
export function findLookalike(ecosystem, rawName) {
  const { names, rank } = LISTS[ecosystem];
  const name = ecosystem === "PyPI" ? canonicalName(ecosystem, rawName).toLowerCase() : rawName.toLowerCase();
  if (rank.has(name)) return null;
  // The exact name as the registry has it: "Picomatch" or a name with a lookalike letter is still compared.
  if (GENUINE_NAMES[ecosystem].has(ecosystem === "PyPI" ? name : rawName)) return null;
  const sk = skeleton(name);
  const me = split(name);
  let best = null;
  const offer = (target, kind, distance) => {
    const c = { target, kind, distance };
    if (!best || distance < best.distance || (distance === best.distance && rank.get(target) < rank.get(best.target))) best = c;
  };
  for (const p of names) {
    if (p === name) return null;
    if (skeleton(p) === sk) { offer(p, "lookalike", 0); continue; }
    if (ecosystem === "npm" && bare(p) === bare(name) && bare(p).length >= 4) { offer(p, "separators", 0); continue; }
    const them = split(p);
    if (me.scope !== null && them.scope !== null) {
      if (me.base === them.base && me.scope !== them.scope && editDistance(me.scope, them.scope, 2) <= Math.max(1, maxEdits(them.scope.length))) offer(p, "scope", 1);
      else if (me.scope === them.scope && maxEdits(them.base.length)) {
        const d = editDistance(me.base, them.base, 2);
        if (d <= maxEdits(them.base.length)) offer(p, "edit", d);
      }
      continue;
    }
    if (me.scope === null && them.scope !== null) {
      // "types-node" or "typesnode" for "@types/node"
      if (bare(name) === bare(them.scope + them.base) && bare(name).length >= 6) offer(p, "scope", 1);
      continue;
    }
    if (me.scope !== null) continue;
    const lim = maxEdits(p.length);
    if (!lim || name.length < 3) continue;
    const d = editDistance(name, p, lim);
    if (d <= lim) offer(p, "edit", d);
  }
  return best;
}

export function describeLookalike(m) {
  switch (m.kind) {
    case "lookalike": return `uses characters that look like "${m.target}"`;
    case "separators": return `is "${m.target}" with its - _ . separators changed`;
    case "scope": return `looks like "${m.target}" under a different or missing scope`;
    default: return `is ${m.distance === 1 ? "one letter" : "two letters"} away from "${m.target}"`;
  }
}

export const _sortedPopular = (eco) => [...LISTS[eco].names].sort(cmp);
