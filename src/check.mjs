// Turns a list of package entries into ranked findings. Three outcomes per package: findings, nothing found, or not
// checked (with the reason). Same entries + same cached data + same clock = same result.
import { validName, hasNonAscii, canonicalName, showName, cleanText, cmp } from "./names.mjs";
import { findLookalike, describeLookalike, isPopular, skeleton } from "./typosquat.mjs";
import { npmPackage, npmAbbreviated, pypiProject, osvLookup, osvAdvisories, osvKey, TTL } from "./registry.mjs";
import { pickNpmVersion, pickPypiVersion, parseSemver, compareSemver, parseRange, parseSpecifier, exactVersion } from "./versions.mjs";

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const sevRank = (s) => SEVERITIES.indexOf(s);

export const RULES = {
  "known-malware": { severity: "critical", title: "Known malware (OSV.dev MAL- advisory)" },
  "removed-as-malware": { severity: "critical", title: "Removed by npm and replaced with a security placeholder" },
  "compromise-notice": { severity: "critical", title: "The registry says this version was compromised or malicious" },
  "not-found": { severity: "high", title: "Not on the registry (possibly a made-up name)" },
  "bad-name": { severity: "high", title: "Name breaks the registry's naming rules or uses lookalike characters" },
  "lookalike-name": { severity: "high", title: "Name looks like a popular package (possible typosquat)" },
  "too-new": { severity: "high", title: "Version published very recently" },
  // Medium, so it is always shown but refuses no install by default: on 50 public AI-built apps every one had such a hole.
  "critical-hole": { severity: "medium", title: "Has a known critical security hole" },
  "version-not-found": { severity: "medium", title: "This version is not on the registry" },
  "install-script": { severity: "medium", title: "Runs a script when installed" },
  "deprecated": { severity: "low", title: "Deprecated or yanked" },
  "other-advisories": { severity: "low", title: "Has other security advisories (not malware)" },
};

const COMPROMISE = /\b(compromis\w*|malicious|malware|hijack\w*|backdoor\w*|stolen|credential[- ]steal\w*|do not (use|install) this version)\b/i;
const DAY = 86_400_000;

async function pool(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}

// Do the releases before this one run an install script too? "usual" when at least half of the ten before it do (esbuild,
// fsevents, sharp), "new" when none of the earlier ones we know of does, else "some".
export function scriptHistory(version, versions) {
  const me = parseSemver(version);
  if (!me) return "some";
  const before = Object.keys(versions)
    .map((v) => ({ v, s: parseSemver(v) }))
    .filter((x) => x.s && compareSemver(x.s, me) < 0)
    .sort((a, b) => compareSemver(b.s, a.s))
    .slice(0, 10);
  const having = before.filter((x) => versions[x.v].scripts?.length).length;
  if (before.length >= 3 && having * 2 >= before.length) return "usual";
  return before.length && !having ? "new" : "some";
}

const age = (now, iso) => {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? (now - t) / DAY : null;
};
const fmtDays = (d) => (d < 1 ? `${Math.max(0, Math.round(d * 24))} hours` : `${Math.floor(d)} day${Math.floor(d) === 1 ? "" : "s"}`);

// The full npm document is needed for publish times and the first-publish date. It is skipped when the package's
// document hasn't changed for --min-age days (then no version can be newer than that), the name isn't a lookalike,
// and the latest tag doesn't look like npm's "-security" placeholder.
export function needFullNpm(m, it, ctx) {
  if (!m.exists || m.partial) return false; // partial: too big to read whole; the full one is bigger still
  if (it.lookalike) return true;
  if (/-security$/.test(m.distTags.latest ?? "") || !Object.keys(m.versions).length) return true;
  const a = m.modified ? age(ctx.now, m.modified) : null;
  return a === null || a < ctx.minAgeDays;
}

// The critical ones among a version's advisories, each hole once (PyPI often has a PYSEC and a GHSA id for the same one),
// and the lowest version that closes them all, when OSV.dev gives one for each.
export function criticalHoles(name, version, ids, levels) {
  const all = ids.filter((id) => levels.get(id)?.critical);
  const shown = [];
  for (const id of all) if (!shown.some((s) => levels.get(id).aliases.includes(s.id) || levels.get(s.id).aliases.includes(id))) shown.push({ id, summary: levels.get(id).summary });
  const me = parseSemver(version);
  let fixed = null;
  for (const { id } of shown) {
    const hit = me && levels.get(id).fixes.find(([n, from, to]) => n === name && parseSemver(to) && compareSemver(me, parseSemver(to)) < 0 && (from === "0" || (parseSemver(from) && compareSemver(me, parseSemver(from)) >= 0)));
    if (!hit) { fixed = null; break; }
    if (!fixed || compareSemver(parseSemver(hit[2]), parseSemver(fixed)) > 0) fixed = hit[2];
  }
  return { ids: all, count: shown.length, shown: shown.slice(0, 3), fixed };
}

// entries: from parsers.readProject or wrap. ctx: { now, offline, minAgeDays, cache, transport, fetchImpl }.
export async function checkEntries(entries, ctx) {
  // One item per package+version (or package+range); files are merged.
  const items = new Map();
  for (const e of entries) {
    const canon = validName(e.ecosystem, e.name) ? canonicalName(e.ecosystem, e.name) : e.name;
    const key = `${e.ecosystem}\u0000${canon}\u0000${e.version ?? ""}\u0000${e.version ? "" : e.spec ?? ""}\u0000${e.notRegistry ?? ""}`;
    const it = items.get(key) || { ...e, files: new Set(), installScript: false, direct: false };
    it.files.add(e.file);
    it.installScript ||= !!e.installScript;
    it.direct ||= !!e.direct; // named by the project or the command itself, not brought in by another package
    items.set(key, it);
  }
  const list = [...items.values()];
  const findings = [];
  const notChecked = [];
  const add = (it, rule, reason, extra = {}) => findings.push({ rule, severity: extra.severity || RULES[rule].severity, ecosystem: it.ecosystem, name: it.name, version: it.resolved ?? it.version ?? null, files: [...it.files].sort(cmp), reason, ...extra });
  const skip = (it, reason, kind = "failed") => notChecked.push({ kind, ecosystem: it.ecosystem, name: it.name, version: it.version ?? null, spec: it.spec ?? null, files: [...it.files].sort(cmp), reason: cleanText(reason, 200) });

  // 1. Names, offline.
  const online = [];
  for (const it of list) {
    if (it.notRegistry) { skip(it, it.notRegistry, "not-registry"); continue; }
    if (!validName(it.ecosystem, it.name)) {
      const look = findLookalike(it.ecosystem, it.name);
      const why = hasNonAscii(it.name) ? "has characters outside plain ASCII, which the registry doesn't allow in new names" : "breaks the registry's naming rules";
      add(it, "bad-name", `The name ${why}.${look ? ` It ${describeLookalike(look)}.` : ""} Package Guard did not look it up.`, look ? { alternative: look.target } : {});
      continue;
    }
    it.lookalike = findLookalike(it.ecosystem, it.name);
    online.push(it);
  }

  // 2. Registry metadata.
  const lookup = async (it, opts) => {
    if (it.ecosystem === "PyPI") return pypiProject(ctx, it.name, it.version, opts);
    const abbr = await npmAbbreviated(ctx, it.name, it.version, opts);
    if (!abbr.ok || !needFullNpm(abbr.value, it, ctx)) return abbr;
    const full = await npmPackage(ctx, it.name, it.version, opts);
    // If the full document can't be read, the short one still answers everything but the age, and the age check
    // is reported as failed (it blocks wrap, like any failed lookup).
    return full.ok ? full : { ...abbr, ageError: full.reason };
  };
  await pool(online, 12, async (it) => {
    // No pinned version: what gets installed is whatever is newest now, so the cache may be 10 minutes old at most.
    it.meta = await lookup(it, it.version ? {} : { maxAgeMs: TTL.missing });
    // A cached summary from before this version was published: ask the registry again.
    const m = it.meta.ok ? it.meta.value : null;
    if (it.meta.fromCache && !ctx.offline && it.version && m?.exists && !m.versions[it.version]) it.meta = await lookup(it, { force: true });
  });

  for (const it of online) {
    const r = it.meta;
    if (!r.ok) { it.unchecked = r.reason; continue; }
    const m = r.value;
    if (!m.exists) {
      // Lovable's own packages can live only in its copy of npm: that is not a made-up name.
      if (it.mirror && it.name.startsWith("@lovable.dev/")) it.unchecked = { reason: `from ${it.mirror} and not on npm`, kind: "not-registry" };
      else it.missing = true;
      continue;
    }
    if (it.ecosystem === "npm") {
      if (m.holding || m.unpublished) { it.removed = m.holding ? "holding" : "unpublished"; continue; }
      if (!it.version) {
        const pick = pickNpmVersion(it.spec, Object.keys(m.versions), m.distTags);
        if (pick) { it.resolved = pick.version; it.resolvedHow = pick.how; }
        else if (m.distTags.latest && !parseRange(it.spec ?? "") && !Object.hasOwn(m.distTags, (it.spec ?? "").trim())) { it.resolved = m.distTags.latest; it.resolvedHow = `range "${cleanText(it.spec ?? "", 40)}" not understood; checked the latest version`; }
      }
    } else if (!it.version) {
      const pick = pickPypiVersion(it.spec, Object.entries(m.versions).map(([version, v]) => ({ version, yanked: v.yanked })));
      if (pick) { it.resolved = pick.version; it.resolvedHow = pick.how; }
      else if (m.latest && !parseSpecifier(it.spec ?? "")) { it.resolved = m.latest; it.resolvedHow = `requirement "${cleanText(it.spec ?? "", 40)}" not understood; checked the latest version`; }
    }
    // An exact version the registry no longer has: hijacked releases are pulled within hours, so it is still looked up.
    if (!it.version && !it.resolved) it.resolved = exactVersion(it.ecosystem, it.spec) ?? undefined;
  }

  // 3. OSV: with the exact version when there is one; by name only when the package is gone from the registry.
  const queries = [];
  for (const it of online) {
    const version = it.version ?? it.resolved ?? null;
    if (it.unchecked && !version) continue;
    if (!version && !it.missing && !it.removed) continue;
    it.osvQuery = { ecosystem: it.ecosystem, name: canonicalName(it.ecosystem, it.name), version: it.missing || it.removed ? null : version };
    queries.push(it.osvQuery);
  }
  const osv = queries.length ? await osvLookup(ctx, queries) : new Map();

  const levels = await osvAdvisories(ctx, [...osv.values()].flatMap((o) => (o?.ok ? o.ids.filter((id) => !id.startsWith("MAL-")) : [])));

  // 4. Findings.
  for (const it of online) {
    const o = it.osvQuery ? osv.get(osvKey(it.osvQuery)) : null;
    const mal = o?.ok ? o.ids.filter((id) => id.startsWith("MAL-")) : [];
    let other = o?.ok ? o.ids.filter((id) => !id.startsWith("MAL-")) : [];
    if (mal.length) add(it, "known-malware", `OSV.dev lists this as malicious: ${mal.join(", ")}. Do not install it. If it was installed, treat the machine's keys and tokens as exposed.`, { advisories: mal });
    const look = it.lookalike;
    const lookText = look ? ` The name ${describeLookalike(look)}.` : "";
    if (it.removed) add(it, "removed-as-malware", (it.removed === "holding" ? "npm replaced this package with a \"security holding\" placeholder, which it does when it removes a malicious package." : "Every version of this package was unpublished from npm, so an install fails or picks up whoever takes the name next.") + lookText, { ...(look ? { alternative: look.target } : {}), ...(it.removed === "holding" ? {} : { severity: "high" }) });
    if (it.missing) add(it, "not-found", `There is no package by this name on ${it.ecosystem === "npm" ? "npm" : "PyPI"}. A coding assistant may have made the name up, and anyone could register it later and fill it with malware.${lookText}`, look ? { alternative: look.target } : {});
    if (look && !it.missing && !it.removed) {
      const m = it.meta.ok ? it.meta.value : null;
      const firstSeen = m ? (m.created || Object.values(m.versions).map((v) => v.time).filter(Boolean).sort()[0]) : null;
      const a = firstSeen ? age(ctx.now, firstSeen) : null;
      const older = a !== null && a > 365;
      add(it, "lookalike-name", `The name ${describeLookalike(look)}.${older ? ` This package has been on the registry for over a year, so it may be a real, separate package: check you meant it.` : ""} Did you mean ${look.target}?`, { alternative: look.target, severity: older ? "medium" : "high", lookalike: look.kind });
    }
    if (it.unchecked) { typeof it.unchecked === "string" ? skip(it, it.unchecked) : skip(it, it.unchecked.reason, it.unchecked.kind); continue; }
    if (o && !o.ok) skip(it, `malware check not done: ${o.reason}`);
    if (it.missing || it.removed) continue;
    const m = it.meta.value;
    const version = it.version ?? it.resolved;
    if (!version) { skip(it, `no version on the registry fits "${cleanText(it.spec ?? "", 40)}"`, "partial"); continue; }
    const v = m.versions[version];
    const how = it.resolvedHow ? ` (${it.resolvedHow})` : "";
    if (!v) {
      if (m.partial) { skip(it, "registry document too large; only part of it was read", "partial"); continue; }
      add(it, "version-not-found", `Version ${showName(version)} is not on the registry: it was removed, or never published${how}.`);
      continue;
    }
    const quiet = m.modified ? age(ctx.now, m.modified) : null;
    if (v.time) {
      const a = age(ctx.now, v.time);
      if (a !== null && a < ctx.minAgeDays) add(it, "too-new", `Version ${showName(version)} was published ${fmtDays(a)} ago${how}, less than the ${ctx.minAgeDays}-day wait. Most hijacked releases are found and pulled within days. Wait, or pin the previous version.`, { publishedAt: v.time });
    } else if (quiet !== null && quiet >= ctx.minAgeDays) {
      // Nothing in the package changed for longer than the wait, so this version is older than that too.
    } else if (it.meta.ageError) {
      skip(it, `age check not done: the full registry document could not be read (${it.meta.ageError})`);
    } else if (!m.partial || it.ecosystem === "PyPI") {
      skip(it, "publish time not given by the registry, so the age check was not done", "partial");
    } else skip(it, "registry document too large to read the publish time, so the age check was not done", "partial");
    if (it.ecosystem === "npm") {
      const scripts = v.scripts.length ? v.scripts : it.installScript ? ["install"] : [];
      const which = v.scriptsByFlag || !v.scripts.length ? "an install script (preinstall, install or postinstall)" : `${scripts.join(", ")} script${scripts.length > 1 ? "s" : ""}`;
      if (scripts.length) {
        const history = m.partial ? "some" : scriptHistory(version, m.versions);
        const about = history === "usual" ? "Its earlier versions do too, as packages with native builds often do." : history === "new" ? "The versions before it did not: check why this one does. Malware uses install scripts to run at once." : "Real packages do this too (native builds); malware uses it to run on install.";
        add(it, "install-script", `Runs ${which} when installed, with your user's access. ${about} Use --ignore-scripts if you don't need it.`, { scripts, scriptHistory: history, ...(history === "usual" ? { severity: "low" } : {}) });
      }
      if (v.deprecated) {
        if (COMPROMISE.test(v.deprecated)) add(it, "compromise-notice", `The registry's deprecation note for this version reads: "${v.deprecated}"`);
        else add(it, "deprecated", `Deprecated. The registry's note reads: "${v.deprecated}"`);
      }
    } else if (v.yanked) {
      if (v.yankedReason && COMPROMISE.test(v.yankedReason)) add(it, "compromise-notice", `PyPI yanked this version. The reason given reads: "${v.yankedReason}"`);
      else add(it, "deprecated", `PyPI yanked this version.${v.yankedReason ? ` The reason given reads: "${v.yankedReason}"` : ""}`);
    }
    const holes = criticalHoles(it.name, version, other, levels);
    if (holes.ids.length) {
      const n = holes.count;
      const list = holes.shown.map((h) => `${h.summary || "no summary given"} (${h.id})`).join("; ");
      const fix = holes.fixed ? ` ${n === 1 ? "Fixed" : "All fixed"} in ${showName(holes.fixed)}.` : it.ecosystem === "npm" ? " OSV.dev doesn't list a fixed version for " + (n === 1 ? "it." : "all of them.") : " Run pip-audit to see which version fixes it.";
      const who = it.direct ? "Update it" : "Another package brings this one in, so update that package";
      add(it, "critical-hole", `${n === 1 ? "A hole" : `${n} holes`} rated critical: ${list}${n > holes.shown.length ? "; …" : ""}.${fix} ${who}, then build and test. Whether it can be reached in your app depends on how you use it.`, { advisories: holes.ids, ...(holes.fixed ? { fixedIn: holes.fixed } : {}), severity: it.direct ? "medium" : "low" });
      other = other.filter((id) => !holes.ids.includes(id));
    }
    const unread = other.filter((id) => !levels.get(id)?.ok).length;
    if (other.length) add(it, "other-advisories", `OSV.dev has ${other.length} advisor${other.length === 1 ? "y" : "ies"} for this version that ${other.length === 1 ? "is" : "are"} not malware: ${other.slice(0, 5).join(", ")}${other.length > 5 ? ", …" : ""}. Run ${it.ecosystem === "npm" ? "npm audit" : "pip-audit"} for details.${unread ? ` How serious ${unread === 1 ? "one of them is" : `${unread} of them are`} could not be read.` : ""}`, { advisories: other });
  }

  findings.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || cmp(a.ecosystem, b.ecosystem) || cmp(a.name, b.name) || cmp(a.version ?? "", b.version ?? "") || cmp(a.rule, b.rule));
  notChecked.sort((a, b) => cmp(a.ecosystem, b.ecosystem) || cmp(a.name, b.name) || cmp(a.version ?? "", b.version ?? "") || cmp(a.reason, b.reason));
  const flagged = new Set(findings.map((f) => `${f.ecosystem}\u0000${f.name}`));
  const unchecked = new Set(notChecked.map((n) => `${n.ecosystem}\u0000${n.name}`));
  const nothingFound = list.filter((it) => !flagged.has(`${it.ecosystem}\u0000${it.name}`) && !unchecked.has(`${it.ecosystem}\u0000${it.name}`)).length;
  return { packages: list.length, findings, notChecked, nothingFound };
}

export const _internal = { COMPROMISE, skeleton, isPopular, parseSemver };
