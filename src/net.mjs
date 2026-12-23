// The only way Package Guard reaches the network. Every request goes through guardedFetch, which:
// - allows exactly three hosts (ALLOWED_HOSTS), over https, on the default port, with no user name or password;
// - allows GET to any of them, and POST only to https://api.osv.dev/v1/querybatch;
// - follows at most 3 redirects, by hand, checking every hop against the same rules;
// - stops after a time limit that covers the whole body, and after a byte cap on the (decoded) body.
//
// Tests cannot reach the real hosts. PKGGUARD_TEST_TRANSPORT may send an allowed host's requests to a server on this
// computer's loopback address instead (127.0.0.1, [::1] or localhost), and nowhere else. The allow-list is still
// checked on the real address first, and every report says when this is on (transportNotice).
import { VERSION } from "./version.mjs";

export const ALLOWED_HOSTS = Object.freeze(["api.osv.dev", "registry.npmjs.org", "pypi.org"]);
export const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const MAX_REDIRECTS = 3;
const LOOPBACK = new Set(["127.0.0.1", "[::1]", "localhost"]);

export class NetError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code; // blocked | timeout | too-large | network | redirect | status
  }
}

// Throws NetError("blocked") unless the address and method are allowed.
export function assertAllowed(url, method = "GET") {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new NetError("blocked", `not an address: ${String(url).slice(0, 80)}`);
  }
  if (u.protocol !== "https:") throw new NetError("blocked", `only https is allowed (${u.protocol})`);
  if (u.username || u.password) throw new NetError("blocked", "addresses with a user name or password are not allowed");
  if (u.port !== "") throw new NetError("blocked", "only the default https port is allowed");
  if (!ALLOWED_HOSTS.includes(u.hostname)) throw new NetError("blocked", `host not on the allow-list: ${u.hostname}`);
  if (method === "GET") return u;
  if (method === "POST" && u.origin + u.pathname === OSV_BATCH_URL && u.search === "") return u;
  throw new NetError("blocked", `${method} is not allowed to ${u.hostname}${u.pathname}`);
}

// Reads PKGGUARD_TEST_TRANSPORT: {"registry.npmjs.org": "http://127.0.0.1:4100", ...}. Only allowed hosts may be
// mapped, and only to a loopback address. Anything else is an error, never silently ignored.
export function readTransport(env = process.env) {
  const raw = env.PKGGUARD_TEST_TRANSPORT;
  if (!raw) return null;
  let map;
  try {
    map = JSON.parse(raw);
  } catch {
    throw new NetError("blocked", "PKGGUARD_TEST_TRANSPORT is not valid JSON");
  }
  if (!map || typeof map !== "object" || Array.isArray(map)) throw new NetError("blocked", "PKGGUARD_TEST_TRANSPORT must be an object");
  const out = new Map();
  for (const [host, target] of Object.entries(map)) {
    if (!ALLOWED_HOSTS.includes(host)) throw new NetError("blocked", `PKGGUARD_TEST_TRANSPORT names a host not on the allow-list: ${host}`);
    let t;
    try {
      t = new URL(String(target));
    } catch {
      throw new NetError("blocked", `PKGGUARD_TEST_TRANSPORT target is not an address: ${host}`);
    }
    if (t.protocol !== "http:" || !LOOPBACK.has(t.hostname) || t.username || t.password || (t.pathname !== "/" && t.pathname !== "") || t.search) {
      throw new NetError("blocked", `PKGGUARD_TEST_TRANSPORT may only point at http://127.0.0.1:<port> (got ${t.origin} for ${host})`);
    }
    out.set(host, t.origin);
  }
  return out;
}

export function transportNotice(transport) {
  if (!transport || transport.size === 0) return null;
  return `Test transport on: lookups for ${[...transport.keys()].sort().join(", ")} went to a server on this computer, not the real registry.`;
}

async function readCapped(res, maxBytes) {
  const len = Number(res.headers.get("content-length"));
  if (Number.isFinite(len) && len > maxBytes) {
    try { await res.body?.cancel(); } catch {}
    throw new NetError("too-large", `response larger than ${maxBytes} bytes`);
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch {}
      throw new NetError("too-large", `response larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString("utf8");
}

// Returns { status, text, url } for 2xx and 404. Other statuses throw NetError("status").
export async function guardedFetch(url, { method = "GET", body, timeoutMs = 20000, maxBytes = 8 * 1024 * 1024, accept = "application/json", transport = null, fetchImpl = globalThis.fetch } = {}) {
  let logical = assertAllowed(url, method);
  const signal = AbortSignal.timeout(timeoutMs);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const base = transport?.get(logical.hostname);
    const actual = base ? base + logical.pathname + logical.search : logical.href;
    let res;
    try {
      res = await fetchImpl(actual, {
        method,
        body: method === "POST" ? body : undefined,
        redirect: "manual",
        signal,
        // gzip, not the default brotli: the same npm document arrived about 3x faster in tests on 22 Dec 2026.
        headers: { accept, "accept-encoding": "gzip", "user-agent": `pkgguard/${VERSION}`, ...(method === "POST" ? { "content-type": "application/json" } : {}) },
      });
    } catch (e) {
      if (signal.aborted) throw new NetError("timeout", `no answer within ${timeoutMs} ms from ${logical.hostname}`);
      throw new NetError("network", `could not reach ${logical.hostname}: ${e?.cause?.code || e?.message || "error"}`);
    }
    if (res.status >= 300 && res.status < 400) {
      try { await res.body?.cancel(); } catch {}
      const loc = res.headers.get("location");
      if (!loc) throw new NetError("redirect", `redirect without a location from ${logical.hostname}`);
      if (method !== "GET" && res.status !== 307 && res.status !== 308) throw new NetError("redirect", `${method} redirect not followed`);
      // Relative locations resolve against the real address, never the test transport.
      logical = assertAllowed(new URL(loc, logical).href, method);
      continue;
    }
    let text;
    try {
      text = await readCapped(res, maxBytes);
    } catch (e) {
      if (e instanceof NetError) throw e;
      if (signal.aborted) throw new NetError("timeout", `no full answer within ${timeoutMs} ms from ${logical.hostname}`);
      throw new NetError("network", `reading from ${logical.hostname} failed`);
    }
    if (res.status === 404 || (res.status >= 200 && res.status < 300)) return { status: res.status, text, url: logical.href };
    throw new NetError("status", `${logical.hostname} answered ${res.status}`);
  }
  throw new NetError("redirect", `more than ${MAX_REDIRECTS} redirects`);
}
