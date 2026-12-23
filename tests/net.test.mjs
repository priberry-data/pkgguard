import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { ROOT } from "./helpers.mjs";
import { assertAllowed, guardedFetch, readTransport, ALLOWED_HOSTS, NetError } from "../src/net.mjs";

const blocked = (fn) => assert.throws(fn, (e) => e instanceof NetError && e.code === "blocked");

test("allow-list is exactly the three hosts", () => {
  assert.deepEqual([...ALLOWED_HOSTS].sort(), ["api.osv.dev", "pypi.org", "registry.npmjs.org"]);
});

test("allow-list: GETs to the three hosts pass, everything else is refused", () => {
  for (const u of ["https://registry.npmjs.org/lodash", "https://pypi.org/pypi/requests/json", "https://api.osv.dev/v1/vulns/MAL-1"]) assertAllowed(u);
  for (const u of [
    "http://registry.npmjs.org/lodash", // not https
    "https://registry.npmjs.org.evil.example/lodash", // suffix trick
    "https://evil.example/registry.npmjs.org",
    "https://npmjs.org/lodash",
    "https://files.pythonhosted.org/x.tar.gz", // tarballs are never fetched
    "https://registry.npmjs.org:8443/lodash", // other port
    "https://user:pw@registry.npmjs.org/lodash",
    "https://127.0.0.1/lodash",
    "file:///etc/passwd",
    "not a url",
  ]) blocked(() => assertAllowed(u));
});

test("allow-list: POST only to OSV's batch query", () => {
  assertAllowed("https://api.osv.dev/v1/querybatch", "POST");
  blocked(() => assertAllowed("https://api.osv.dev/v1/query", "POST"));
  blocked(() => assertAllowed("https://api.osv.dev/v1/querybatch?x=1", "POST"));
  blocked(() => assertAllowed("https://registry.npmjs.org/-/v1/login", "POST"));
  blocked(() => assertAllowed("https://registry.npmjs.org/lodash", "PUT"));
  blocked(() => assertAllowed("https://pypi.org/pypi/x/json", "DELETE"));
});

test("test transport accepts only allowed hosts mapped to loopback", () => {
  assert.equal(readTransport({}), null);
  assert.equal(readTransport({ PKGGUARD_TEST_TRANSPORT: '{"pypi.org":"http://127.0.0.1:9"}' }).get("pypi.org"), "http://127.0.0.1:9");
  blocked(() => readTransport({ PKGGUARD_TEST_TRANSPORT: '{"pypi.org":"http://10.0.0.1:9"}' }));
  blocked(() => readTransport({ PKGGUARD_TEST_TRANSPORT: '{"pypi.org":"https://evil.example"}' }));
  blocked(() => readTransport({ PKGGUARD_TEST_TRANSPORT: '{"evil.example":"http://127.0.0.1:9"}' }));
  blocked(() => readTransport({ PKGGUARD_TEST_TRANSPORT: '{"pypi.org":"http://127.0.0.1:9/path"}' }));
  blocked(() => readTransport({ PKGGUARD_TEST_TRANSPORT: "nope" }));
});

test("no other source file opens network connections", () => {
  const src = path.join(ROOT, "src");
  const files = [...fs.readdirSync(src).filter((f) => f.endsWith(".mjs")).map((f) => path.join(src, f)), path.join(ROOT, "bin", "pkgguard.mjs")];
  for (const f of files) {
    const t = fs.readFileSync(f, "utf8");
    if (path.basename(f) !== "net.mjs") assert.doesNotMatch(t, /\bfetch\s*\(|fetchImpl\s*\(/, `${f} calls fetch directly`);
    assert.doesNotMatch(t, /from\s+"node:(http|https|net|tls|dgram|dns)"/, `${f} imports a network module`);
  }
});

function server(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, "127.0.0.1", () => resolve({ s, base: `http://127.0.0.1:${s.address().port}`, close: () => new Promise((r) => { s.closeAllConnections(); s.close(r); }) }));
  });
}

test("redirects: followed on the allow-list, refused off it", async () => {
  const hits = [];
  const srv = await server((req, res) => {
    hits.push(req.url);
    if (req.url === "/a") { res.writeHead(301, { location: "/b" }); return res.end(); }
    if (req.url === "/b") { res.writeHead(200); return res.end('{"ok":true}'); }
    if (req.url === "/off") { res.writeHead(302, { location: "https://evil.example/steal" }); return res.end(); }
    if (req.url === "/http") { res.writeHead(302, { location: "http://registry.npmjs.org/x" }); return res.end(); }
    if (req.url === "/loop") { res.writeHead(302, { location: "/loop" }); return res.end(); }
    res.writeHead(404); res.end();
  });
  const transport = new Map([["registry.npmjs.org", srv.base]]);
  try {
    const r = await guardedFetch("https://registry.npmjs.org/a", { transport });
    assert.equal(r.status, 200);
    assert.equal(r.url, "https://registry.npmjs.org/b");
    await assert.rejects(guardedFetch("https://registry.npmjs.org/off", { transport }), (e) => e.code === "blocked");
    await assert.rejects(guardedFetch("https://registry.npmjs.org/http", { transport }), (e) => e.code === "blocked");
    await assert.rejects(guardedFetch("https://registry.npmjs.org/loop", { transport }), (e) => e.code === "redirect");
    assert.ok(!hits.includes("/steal"));
  } finally {
    await srv.close();
  }
});

test("size cap, time limit, 404 and other statuses", async () => {
  const srv = await server((req, res) => {
    if (req.url === "/big") { res.writeHead(200); res.write("x".repeat(5000)); return res.end("x".repeat(5000)); }
    if (req.url === "/biglen") { res.writeHead(200, { "content-length": "999999999" }); return res.end("x"); }
    if (req.url === "/slow") { res.writeHead(200); res.write("{"); return; } // never finishes
    if (req.url === "/500") { res.writeHead(500); return res.end(); }
    res.writeHead(404); res.end("{}");
  });
  const transport = new Map([["pypi.org", srv.base]]);
  try {
    await assert.rejects(guardedFetch("https://pypi.org/big", { transport, maxBytes: 4096 }), (e) => e.code === "too-large");
    await assert.rejects(guardedFetch("https://pypi.org/biglen", { transport, maxBytes: 4096 }), (e) => e.code === "too-large");
    await assert.rejects(guardedFetch("https://pypi.org/slow", { transport, timeoutMs: 300 }), (e) => e.code === "timeout");
    await assert.rejects(guardedFetch("https://pypi.org/500", { transport }), (e) => e.code === "status");
    assert.equal((await guardedFetch("https://pypi.org/nothing", { transport })).status, 404);
  } finally {
    await srv.close();
  }
});

test("without a transport, the real address is the one fetched", async () => {
  const seen = [];
  const fake = async (url, opts) => { seen.push([url, opts.method, opts.redirect]); return new Response("{}", { status: 200 }); };
  await guardedFetch("https://registry.npmjs.org/lodash", { fetchImpl: fake });
  assert.deepEqual(seen, [["https://registry.npmjs.org/lodash", "GET", "manual"]]);
});
