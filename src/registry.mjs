// Read-only lookups on the public registries and OSV.dev, through net.mjs, kept in the cache as small summaries.
// Every lookup answers { ok: true, value } or { ok: false, reason }: a lookup that fails is "not checked", and only a
// 404 means "not on the registry".
//
// npm: the abbreviated package document first (Accept: application/vnd.npm.install-v1+json): small, with each
//   version's install-script flag and deprecation, and the document's "modified" time, but no publish times. The full
//   document (https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md) is read only when a publish time or the
//   first-publish date is needed: see needFullNpm in check.mjs. Formats:
//   https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md PyPI: JSON API, https://docs.pypi.org/api/json/. OSV: POST /v1/querybatch,
//   https://google.github.io/osv.dev/post-v1-querybatch/ (ids only; a query with more results carries a
//   next_page_token, sent back as that query's page_token). Queries go in chunks of 1000.
import { guardedFetch, NetError, OSV_BATCH_URL } from "./net.mjs";
import { npmPath, normalizePypi, cleanText } from "./names.mjs";

const HOUR = 3600_000;
// Registry summaries change slowly (publish times never change); malware data is kept fresher.
export const TTL = { found: 6 * HOUR, missing: 10 * 60_000, osv: HOUR, advisory: 24 * HOUR };
const NPM_MAX = 64 * 1024 * 1024;
const PYPI_MAX = 32 * 1024 * 1024;
const OSV_CHUNK = 1000;
const OSV_MAX_PAGES = 10;

const reasonOf = (e) => (e instanceof NetError ? e.message : "lookup failed");

// force: skip the cache (used when a cached summary predates the version being checked).
// maxAgeMs: a shorter limit (used for installs without a pinned version, where a new release matters at once).
async function cached(ctx, key, fetcher, { force = false, maxAgeMs = TTL.found } = {}) {
  const hit = ctx.cache.get(key, { ttlMs: Math.min(TTL.found, maxAgeMs), now: ctx.now, offline: ctx.offline });
  if (hit && (ctx.offline || !force) && (ctx.offline || hit.value.exists !== false || ctx.now - hit.storedAt <= TTL.missing)) return { ok: true, value: hit.value, fromCache: true };
  if (ctx.offline) return { ok: false, reason: "offline and not in the cache" };
  try {
    const value = await fetcher();
    ctx.cache.set(key, value, ctx.now);
    return { ok: true, value };
  } catch (e) {
    return { ok: false, reason: reasonOf(e) };
  }
}

const SCRIPT_HOOKS = ["preinstall", "install", "postinstall"];

export function summarizeNpm(doc) {
  if (!doc || typeof doc !== "object") throw new NetError("status", "npm answered with something that is not a package document");
  const time = doc.time && typeof doc.time === "object" ? doc.time : {};
  const versions = {};
  for (const [v, m] of Object.entries(doc.versions && typeof doc.versions === "object" ? doc.versions : {})) {
    const scripts = m && typeof m.scripts === "object" && m.scripts ? SCRIPT_HOOKS.filter((h) => typeof m.scripts[h] === "string") : [];
    if (m && m.hasInstallScript === true && !scripts.length) scripts.push("install");
    versions[v] = {
      time: typeof time[v] === "string" ? time[v] : null,
      scripts,
      deprecated: m && typeof m.deprecated === "string" ? cleanText(m.deprecated) : null,
    };
  }
  const modified = typeof time.modified === "string" ? time.modified : null;
  const distTags = {};
  for (const [k, v] of Object.entries(doc["dist-tags"] && typeof doc["dist-tags"] === "object" ? doc["dist-tags"] : {})) if (typeof v === "string") distTags[k] = v;
  const latest = distTags.latest;
  const holding = !!latest && /-security$/.test(latest) && /security holding package/i.test(String(doc.versions?.[latest]?.description ?? ""));
  const unpublished = !Object.keys(versions).length && !!time.unpublished;
  return { exists: true, holding, unpublished, distTags, versions, created: typeof time.created === "string" ? time.created : null, modified, partial: false, abbreviated: false };
}

export function summarizeNpmAbbreviated(doc) {
  if (!doc || typeof doc !== "object") throw new NetError("status", "npm answered with something that is not a package document");
  const versions = {};
  for (const [v, m] of Object.entries(doc.versions && typeof doc.versions === "object" ? doc.versions : {})) {
    versions[v] = { time: null, scripts: m && m.hasInstallScript === true ? ["install"] : [], scriptsByFlag: true, deprecated: m && typeof m.deprecated === "string" ? cleanText(m.deprecated) : null };
  }
  const distTags = {};
  for (const [k, v] of Object.entries(doc["dist-tags"] && typeof doc["dist-tags"] === "object" ? doc["dist-tags"] : {})) if (typeof v === "string") distTags[k] = v;
  return { exists: true, holding: false, unpublished: false, distTags, versions, created: null, modified: typeof doc.modified === "string" ? doc.modified : null, partial: false, abbreviated: true };
}

export function npmAbbreviated(ctx, name, versionHint, opts) {
  return cached(ctx, `npm:abbr:${name}`, async () => {
    const url = `https://registry.npmjs.org/${npmPath(name)}`;
    let r;
    try {
      r = await guardedFetch(url, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: NPM_MAX, timeoutMs: 30000, accept: "application/vnd.npm.install-v1+json" });
    } catch (e) {
      if (!(e instanceof NetError) || e.code !== "too-large") throw e;
      // Even the short document is too big: read the one version's own document (no times; marked partial).
      const v = await guardedFetch(`${url}/${encodeURIComponent(versionHint || "latest")}`, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: 4 * 1024 * 1024 });
      if (v.status === 404) throw new NetError("status", "package document too large and version document missing");
      const m = JSON.parse(v.text);
      return { ...summarizeNpm({ versions: { [m.version]: m }, "dist-tags": versionHint ? {} : { latest: m.version } }), partial: true, abbreviated: true };
    }
    if (r.status === 404) return { exists: false };
    try { return summarizeNpmAbbreviated(JSON.parse(r.text)); } catch (e) { throw e instanceof SyntaxError ? new NetError("status", "npm answered with something that is not JSON") : e; }
  }, opts);
}

export function npmPackage(ctx, name, versionHint, opts) {
  return cached(ctx, `npm:pkg:${name}`, async () => {
    const url = `https://registry.npmjs.org/${npmPath(name)}`;
    try {
      const r = await guardedFetch(url, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: NPM_MAX, timeoutMs: 30000 });
      if (r.status === 404) return { exists: false };
      return summarizeNpm(JSON.parse(r.text));
    } catch (e) {
      if (!(e instanceof NetError) || e.code !== "too-large") throw e instanceof SyntaxError ? new NetError("status", "npm answered with something that is not JSON") : e;
      // Too big to read whole: read the one version's own document. It has scripts and deprecation, not the time.
      const r = await guardedFetch(`${url}/${encodeURIComponent(versionHint || "latest")}`, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: 4 * 1024 * 1024 });
      if (r.status === 404) throw new NetError("status", "package document too large and version document missing");
      const m = JSON.parse(r.text);
      const s = summarizeNpm({ versions: { [m.version]: m }, "dist-tags": versionHint ? {} : { latest: m.version } });
      return { ...s, partial: true };
    }
  }, opts);
}

export function summarizePypi(doc) {
  if (!doc || typeof doc !== "object" || !doc.info) throw new NetError("status", "PyPI answered with something that is not a project document");
  const versions = {};
  for (const [v, files] of Object.entries(doc.releases && typeof doc.releases === "object" ? doc.releases : {})) {
    const list = Array.isArray(files) ? files : [];
    const times = list.map((f) => f?.upload_time_iso_8601).filter((t) => typeof t === "string").sort();
    const yanked = list.length > 0 && list.every((f) => f?.yanked === true);
    const reason = list.map((f) => f?.yanked_reason).find((r) => typeof r === "string" && r);
    versions[v] = { time: times[0] ?? null, yanked, yankedReason: yanked && reason ? cleanText(reason) : null };
  }
  return { exists: true, latest: typeof doc.info.version === "string" ? doc.info.version : null, versions, partial: !doc.releases };
}

export function pypiProject(ctx, name, versionHint, opts) {
  const n = normalizePypi(name);
  return cached(ctx, `pypi:pkg:${n}`, async () => {
    const r = await guardedFetch(`https://pypi.org/pypi/${encodeURIComponent(n)}/json`, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: PYPI_MAX, timeoutMs: 30000 });
    if (r.status === 404) return { exists: false };
    let doc;
    try { doc = JSON.parse(r.text); } catch { throw new NetError("status", "PyPI answered with something that is not JSON"); }
    if (doc.releases || !versionHint) return summarizePypi(doc);
    // Some answers leave out "releases": read the one version instead.
    const v = await guardedFetch(`https://pypi.org/pypi/${encodeURIComponent(n)}/${encodeURIComponent(versionHint)}/json`, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: 4 * 1024 * 1024 });
    const s = summarizePypi({ info: doc.info, releases: v.status === 404 ? {} : { [versionHint]: JSON.parse(v.text).urls } });
    return { ...s, partial: true };
  }, opts);
}

// queries: [{ ecosystem, name, version|null }] -> Map(key -> { ok, ids | reason })
export const osvKey = (q) => `osv:${q.ecosystem}:${q.name}:${q.version ?? "*"}`;

export async function osvLookup(ctx, queries) {
  const out = new Map();
  const todo = [];
  for (const q of queries) {
    const k = osvKey(q);
    if (out.has(k)) continue;
    const hit = ctx.cache.get(k, { ttlMs: TTL.osv, now: ctx.now, offline: ctx.offline });
    if (hit) out.set(k, { ok: true, ids: hit.value });
    else if (ctx.offline) out.set(k, { ok: false, reason: "offline and not in the cache" });
    else { out.set(k, null); todo.push(q); }
  }
  for (let i = 0; i < todo.length; i += OSV_CHUNK) {
    // Each query keeps its own list of ids and its own page token until OSV stops sending one.
    let pending = todo.slice(i, i + OSV_CHUNK).map((q) => ({ q, ids: [], token: null }));
    const done = [];
    try {
      for (let page = 0; pending.length; page++) {
        if (page >= OSV_MAX_PAGES) throw new NetError("status", `OSV had more than ${OSV_MAX_PAGES} pages of results`);
        const body = JSON.stringify({ queries: pending.map(({ q, token }) => ({ package: { name: q.name, ecosystem: q.ecosystem }, ...(q.version ? { version: q.version } : {}), ...(token ? { page_token: token } : {}) })) });
        const r = await guardedFetch(OSV_BATCH_URL, { method: "POST", body, transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: 32 * 1024 * 1024, timeoutMs: 30000 });
        const results = r.status === 200 ? JSON.parse(r.text).results : null;
        if (!Array.isArray(results) || results.length !== pending.length) throw new NetError("status", "OSV answered with an unexpected shape");
        const next = [];
        pending.forEach((p, j) => {
          for (const v of Array.isArray(results[j]?.vulns) ? results[j].vulns : []) if (typeof v?.id === "string" && /^[A-Za-z0-9._:-]{1,80}$/.test(v.id)) p.ids.push(v.id);
          const t = results[j]?.next_page_token;
          if (typeof t === "string" && t) next.push({ ...p, token: t });
          else done.push(p);
        });
        pending = next;
      }
    } catch (e) {
      for (const p of [...pending, ...done].filter((p) => !out.get(osvKey(p.q)))) out.set(osvKey(p.q), { ok: false, reason: e instanceof SyntaxError ? "OSV answered with something that is not JSON" : reasonOf(e) });
      // On any failure the whole chunk is "malware check not done"; nothing partial is cached.
    }
    for (const p of done) {
      if (out.get(osvKey(p.q))?.ok === false) continue;
      const ids = [...new Set(p.ids)].sort();
      ctx.cache.set(osvKey(p.q), ids, ctx.now);
      out.set(osvKey(p.q), { ok: true, ids });
    }
  }
  return out;
}

// How serious each advisory is, and where it was fixed: GET https://api.osv.dev/v1/vulns/<id>. The batch query gives
// ids only. Returns id -> { ok, critical, summary, aliases, fixes } or { ok: false }; a level we couldn't read is never
// taken for "not critical".
export const MAX_ADVISORIES = 600;
export async function osvAdvisories(ctx, ids) {
  const out = new Map();
  const todo = [];
  for (const id of new Set(ids)) {
    const hit = ctx.cache.get(`advisory:${id}`, { ttlMs: TTL.advisory, now: ctx.now, offline: ctx.offline });
    if (hit) out.set(id, { ok: true, ...hit.value });
    else if (ctx.offline || todo.length >= MAX_ADVISORIES) out.set(id, { ok: false });
    else todo.push(id);
  }
  const work = async () => {
    for (let id; (id = todo.pop()); ) {
      try {
        const r = await guardedFetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { transport: ctx.transport, fetchImpl: ctx.fetchImpl, maxBytes: 4 * 1024 * 1024, timeoutMs: 15000 });
        const d = r.status === 200 ? JSON.parse(r.text) : null;
        if (d?.id !== id) throw new NetError("status", "OSV answered with an unexpected shape");
        const fixes = [];
        for (const a of Array.isArray(d.affected) ? d.affected : []) for (const g of Array.isArray(a?.ranges) ? a.ranges : []) {
          if (g?.type !== "SEMVER" || a.package?.ecosystem !== "npm") continue;
          let from = null;
          for (const e of Array.isArray(g.events) ? g.events : []) {
            if (typeof e?.introduced === "string") from = e.introduced;
            else if (typeof e?.fixed === "string" && from !== null) { fixes.push([String(a.package.name), from, e.fixed]); from = null; }
          }
        }
        const value = {
          critical: !d.withdrawn && d.database_specific?.severity === "CRITICAL",
          summary: cleanText(String(d.summary ?? ""), 140),
          aliases: (Array.isArray(d.aliases) ? d.aliases : []).filter((x) => typeof x === "string" && /^[A-Za-z0-9._:-]{1,80}$/.test(x)).slice(0, 10),
          fixes: fixes.slice(0, 200),
        };
        ctx.cache.set(`advisory:${id}`, value, ctx.now);
        out.set(id, { ok: true, ...value });
      } catch {
        out.set(id, { ok: false });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(12, todo.length) }, work));
  return out;
}
