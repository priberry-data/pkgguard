// Just enough of npm's semver ranges and Python's PEP 440 specifiers to say which version an install would pick.
// When a range can't be read, the caller falls back to the latest version and says so.

// ---------- npm semver ----------
const SEMVER = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemver(v) {
  if (typeof v !== "string" || v.length > 256) return null;
  const m = SEMVER.exec(v.trim());
  if (!m) return null;
  return { major: +m[1], minor: +m[2], patch: +m[3], pre: m[4] ? m[4].split(".") : [] };
}

function cmpPre(a, b) {
  if (!a.length && !b.length) return 0;
  if (!a.length) return 1;
  if (!b.length) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] === undefined) return -1;
    if (b[i] === undefined) return 1;
    const an = /^\d+$/.test(a[i]), bn = /^\d+$/.test(b[i]);
    if (an && bn) { const d = +a[i] - +b[i]; if (d) return Math.sign(d); continue; }
    if (an) return -1;
    if (bn) return 1;
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

export function compareSemver(a, b) {
  return Math.sign(a.major - b.major) || Math.sign(a.minor - b.minor) || Math.sign(a.patch - b.patch) || cmpPre(a.pre, b.pre);
}

// A partial like "1", "1.2", "1.x", "*" -> { parts: [1, 2], pre }
function parsePartial(s) {
  const m = /^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(s);
  if (!m) return null;
  const parts = [];
  for (const p of [m[1], m[2], m[3]]) {
    if (p === undefined || /^[xX*]$/.test(p)) break;
    parts.push(+p);
  }
  return { parts, pre: m[4] && parts.length === 3 ? m[4].split(".") : [] };
}

const V = (a, b, c, pre = []) => ({ major: a, minor: b, patch: c, pre });

// Turns one comparator ("^1.2", ">=2", "1.x") into [op, version] pairs.
function comparators(tok) {
  const m = /^(\^|~>?|>=|<=|>|<|=)?\s*(.*)$/.exec(tok);
  const op = m[1] || "";
  const p = parsePartial(m[2] || "*");
  if (!p) return null;
  const [a, b, c] = p.parts;
  const n = p.parts.length;
  if (op === "" || op === "=") {
    if (n === 0) return [];
    if (n === 3) return [["=", V(a, b, c, p.pre)]];
    if (n === 1) return [[">=", V(a, 0, 0)], ["<", V(a + 1, 0, 0, ["0"])]];
    return [[">=", V(a, b, 0)], ["<", V(a, b + 1, 0, ["0"])]];
  }
  if (op === "^") {
    if (n === 0) return [];
    const lo = V(a, b ?? 0, c ?? 0, p.pre);
    if (a > 0 || n === 1) return [[">=", lo], ["<", V(a + 1, 0, 0, ["0"])]];
    if ((b ?? 0) > 0 || n === 2) return [[">=", lo], ["<", V(0, b + 1, 0, ["0"])]];
    return [[">=", lo], ["<", V(0, 0, c + 1, ["0"])]];
  }
  if (op.startsWith("~")) {
    if (n === 0) return [];
    const lo = V(a, b ?? 0, c ?? 0, p.pre);
    if (n === 1) return [[">=", lo], ["<", V(a + 1, 0, 0, ["0"])]];
    return [[">=", lo], ["<", V(a, b + 1, 0, ["0"])]];
  }
  if (n === 0) return op === "<" || op === ">" ? [["<", V(0, 0, 0, ["0"])]] : [];
  if (op === ">") {
    if (n === 3) return [[">", V(a, b, c, p.pre)]];
    return n === 1 ? [[">=", V(a + 1, 0, 0)]] : [[">=", V(a, b + 1, 0)]];
  }
  if (op === ">=") return [[">=", V(a, b ?? 0, c ?? 0, p.pre)]];
  if (op === "<") return [["<", V(a, b ?? 0, c ?? 0, n === 3 ? p.pre : ["0"])]];
  if (op === "<=") {
    if (n === 3) return [["<=", V(a, b, c, p.pre)]];
    return n === 1 ? [["<", V(a + 1, 0, 0, ["0"])]] : [["<", V(a, b + 1, 0, ["0"])]];
  }
  return null;
}

// Returns a list of comparator sets, or null if the range can't be read.
export function parseRange(range) {
  if (typeof range !== "string" || range.length > 1024) return null;
  const r = range.trim();
  if (r === "" || r === "*" || r === "latest") return [[]];
  const sets = [];
  for (const alt of r.split("||")) {
    let s = alt.trim();
    const hy = /^(\S+)\s+-\s+(\S+)$/.exec(s);
    const set = [];
    if (hy) {
      const lo = parsePartial(hy[1]), hi = parsePartial(hy[2]);
      if (!lo || !hi) return null;
      set.push([">=", V(lo.parts[0] ?? 0, lo.parts[1] ?? 0, lo.parts[2] ?? 0, lo.pre)]);
      const c = comparators((hi.parts.length === 3 ? "<=" : "<=") + hy[2]);
      if (!c) return null;
      set.push(...c);
    } else {
      s = s.replace(/(\^|~>?|>=|<=|>|<|=)\s+/g, "$1");
      for (const tok of s.split(/\s+/).filter(Boolean)) {
        const c = comparators(tok);
        if (!c) return null;
        set.push(...c);
      }
    }
    sets.push(set);
  }
  return sets;
}

function test(v, [op, w]) {
  const d = compareSemver(v, w);
  return op === "=" ? d === 0 : op === ">" ? d > 0 : op === ">=" ? d >= 0 : op === "<" ? d < 0 : d <= 0;
}

function satisfiesSet(v, set) {
  if (!set.every((c) => test(v, c))) return false;
  if (!v.pre.length) return true;
  // A prerelease only matches a set that names a prerelease of the same major.minor.patch.
  return set.some(([, w]) => w.pre.length && !(w.pre.length === 1 && w.pre[0] === "0") && w.major === v.major && w.minor === v.minor && w.patch === v.patch);
}

export function satisfies(version, range) {
  const v = typeof version === "string" ? parseSemver(version) : version;
  const sets = typeof range === "string" ? parseRange(range) : range;
  if (!v || !sets) return false;
  return sets.some((s) => satisfiesSet(v, s));
}

// What npm would pick: the "latest" tag if it fits the range, else the highest version that fits.
// Returns { version, how } or null.
export function pickNpmVersion(spec, versions, distTags = {}) {
  const s = (spec ?? "").trim() || "latest";
  if (Object.hasOwn(distTags, s) && typeof distTags[s] === "string") return { version: distTags[s], how: `tag ${s}` };
  if (parseSemver(s) && versions.includes(s.replace(/^v/, ""))) return { version: s.replace(/^v/, ""), how: "exact" };
  const sets = parseRange(s);
  if (!sets) return null;
  const latest = distTags.latest;
  if (latest && satisfies(latest, sets)) return { version: latest, how: "latest tag fits the range" };
  let best = null;
  for (const v of versions) {
    const p = parseSemver(v);
    if (p && satisfies(p, sets) && (!best || compareSemver(p, best.p) > 0)) best = { v, p };
  }
  return best ? { version: best.v, how: "highest version in the range" } : null;
}

// ---------- PEP 440 ----------
const PEP440 = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$/i;

export function parsePep440(s) {
  if (typeof s !== "string" || s.length > 128) return null;
  const m = PEP440.exec(s.trim());
  if (!m) return null;
  const preTag = m[3] ? ({ alpha: "a", beta: "b", c: "rc", pre: "rc", preview: "rc" }[m[3].toLowerCase()] || m[3].toLowerCase()) : null;
  return {
    epoch: +(m[1] || 0),
    release: m[2].split(".").map(Number),
    pre: preTag ? [preTag, +(m[4] || 0)] : null,
    post: m[5] !== undefined ? +m[5] : m[6] ? +(m[7] || 0) : null,
    dev: m[8] ? +(m[9] || 0) : null,
  };
}

export function isPrerelease(p) {
  return !!(p.pre || p.dev !== null);
}

export function comparePep440(a, b) {
  if (a.epoch !== b.epoch) return Math.sign(a.epoch - b.epoch);
  const n = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < n; i++) {
    const d = (a.release[i] || 0) - (b.release[i] || 0);
    if (d) return Math.sign(d);
  }
  // Order within one release: dev < pre < final < post.
  const key = (p) => [
    p.pre === null && p.post === null && p.dev !== null ? -1 : p.pre ? 0 : 1,
    p.pre ? ["a", "b", "rc"].indexOf(p.pre[0]) : 0,
    p.pre ? p.pre[1] : 0,
    p.post === null ? -1 : p.post,
    p.dev === null ? Infinity : p.dev,
  ];
  const ka = key(a), kb = key(b);
  for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] < kb[i] ? -1 : 1;
  return 0;
}

function pepTest(v, op, target) {
  if (op === "===") return v.raw === target;
  if ((op === "==" || op === "!=") && target.endsWith(".*")) {
    const t = parsePep440(target.slice(0, -2));
    if (!t) return false;
    const same = t.release.every((n, i) => (v.p.release[i] || 0) === n) && v.p.epoch === t.epoch;
    return op === "==" ? same : !same;
  }
  const t = parsePep440(target);
  if (!t) return false;
  const d = comparePep440(v.p, t);
  switch (op) {
    case "==": return d === 0;
    case "!=": return d !== 0;
    case ">=": return d >= 0;
    case "<=": return d <= 0;
    case ">": return d > 0;
    case "<": return d < 0;
    case "~=": {
      if (t.release.length < 2) return false;
      const prefix = t.release.slice(0, -1);
      return d >= 0 && prefix.every((n, i) => (v.p.release[i] || 0) === n);
    }
    default: return false;
  }
}

// spec like ">=1.0,<2" or "==2.31.0". Returns null if it can't be read.
export function parseSpecifier(spec) {
  if (typeof spec !== "string" || spec.length > 512) return null;
  const s = spec.trim();
  if (s === "") return [];
  const out = [];
  for (const part of s.split(",")) {
    const m = /^\s*(===|==|!=|~=|>=|<=|>|<)\s*([A-Za-z0-9.*+!_-]+)\s*$/.exec(part);
    if (!m) return null;
    out.push([m[1], m[2]]);
  }
  return out;
}

// What pip would pick, roughly: the highest version that fits and is not yanked; prereleases only if nothing else fits
// or the spec names one. versions: [{ version, yanked }]. Returns { version, how } or null.
export function pickPypiVersion(spec, versions) {
  const sp = parseSpecifier(spec ?? "");
  if (!sp) return null;
  const exact = sp.length === 1 && (sp[0][0] === "==" || sp[0][0] === "===") && !sp[0][1].endsWith(".*") ? sp[0][1] : null;
  const cands = [];
  for (const { version, yanked } of versions) {
    const p = parsePep440(version);
    if (!p) continue;
    const v = { raw: version, p, yanked };
    if (sp.every(([op, t]) => pepTest(v, op, t))) cands.push(v);
  }
  if (exact) {
    const hit = cands[0];
    return hit ? { version: hit.raw, how: "exact" } : null;
  }
  const wantsPre = sp.some(([, t]) => { const p = parsePep440(t.replace(/\.\*$/, "")); return p && isPrerelease(p); });
  const pick = (list) => list.reduce((best, v) => (!best || comparePep440(v.p, best.p) > 0 ? v : best), null);
  const live = cands.filter((v) => !v.yanked);
  const best = pick(live.filter((v) => wantsPre || !isPrerelease(v.p))) || pick(live);
  return best ? { version: best.raw, how: sp.length ? "highest version that fits" : "latest version" } : null;
}

// The one version a spec asks for ("5.6.1", "=5.6.1", "v5.6.1"; "==2.0" for PyPI), or null when it's a range or a tag.
export function exactVersion(ecosystem, spec) {
  if (ecosystem === "npm") {
    const v = String(spec ?? "").trim().replace(/^=?\s*v?/, "");
    return parseSemver(v) ? v : null;
  }
  const sp = parseSpecifier(spec ?? "");
  return sp?.length === 1 && /^={2,3}$/.test(sp[0][0]) && !sp[0][1].includes("*") ? sp[0][1] : null;
}
