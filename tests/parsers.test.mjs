import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { project, tmp } from "./helpers.mjs";
import { readProject, parsePnpmKey, parseRequirement, stripTrailingCommas, classifyNpmSpec, MAX_FILE_BYTES, MAX_ENTRIES } from "../src/parsers.mjs";

const pick = (r) => r.entries.map((e) => [e.ecosystem, e.name, e.version, e.notRegistry ? "X" : e.spec ?? null]).sort((a, b) => (a.join() < b.join() ? -1 : 1));

test("package.json: ranges, aliases and non-registry specs", () => {
  const dir = project({ "package.json": { dependencies: { a: "^1.0.0", b: "npm:real-b@2.0.0", c: "file:../c", d: "github:x/d", e: "user/e", f: "https://x.example/f.tgz", g: "workspace:*" }, devDependencies: { h: "latest" } } });
  assert.deepEqual(pick(readProject(dir)), [
    ["npm", "a", null, "^1.0.0"], ["npm", "c", null, "X"], ["npm", "d", null, "X"], ["npm", "e", null, "X"], ["npm", "f", null, "X"], ["npm", "g", null, "X"], ["npm", "h", null, "latest"], ["npm", "real-b", null, "2.0.0"],
  ]);
});

test("package-lock.json v3 and v1; package.json entries covered by the lockfile are dropped", () => {
  const v3 = { lockfileVersion: 3, packages: {
    "": { name: "app" },
    "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", hasInstallScript: true },
    "node_modules/a/node_modules/@s/b": { version: "2.0.0" },
    "node_modules/alias": { name: "real", version: "3.0.0" },
    "node_modules/priv": { version: "1.0.0", resolved: "https://npm.corp.example/priv/-/priv-1.0.0.tgz" },
    "node_modules/gitdep": { version: "git+ssh://git@github.com/x/y.git#abc" },
    "packages/ws": { version: "0.0.0" },
    "node_modules/ws": { link: true, resolved: "packages/ws" },
  } };
  const r = readProject(project({ "package.json": { dependencies: { a: "^1.0.0", extra: "^9" } }, "package-lock.json": v3 }));
  assert.deepEqual(pick(r), [["npm", "@s/b", "2.0.0", null], ["npm", "a", "1.0.0", null], ["npm", "extra", null, "^9"], ["npm", "gitdep", null, "X"], ["npm", "priv", null, "X"], ["npm", "real", "3.0.0", null]]);
  assert.equal(r.entries.find((e) => e.name === "a").installScript, true);
  const v1 = { lockfileVersion: 1, dependencies: { x: { version: "1.0.0", dependencies: { y: { version: "2.0.0" } } }, z: { version: "npm:zz@3.0.0" } } };
  assert.deepEqual(pick(readProject(project({ "package-lock.json": v1 }))), [["npm", "x", "1.0.0", null], ["npm", "y", "2.0.0", null], ["npm", "zz", "3.0.0", null]]);
});

test("pnpm-lock.yaml keys in versions 5, 6 and 9", () => {
  assert.deepEqual(parsePnpmKey("/lodash/4.17.21:"), { name: "lodash", version: "4.17.21" });
  assert.deepEqual(parsePnpmKey("/@babel/core/7.0.0_peer@1:"), { name: "@babel/core", version: "7.0.0" });
  assert.deepEqual(parsePnpmKey("/@babel/core@7.0.0(supports-color@5.5.0):"), { name: "@babel/core", version: "7.0.0" });
  assert.deepEqual(parsePnpmKey("'@types/node@20.1.0':"), { name: "@types/node", version: "20.1.0" });
  const yaml = [
    "lockfileVersion: '9.0'",
    "importers:",
    "  .:",
    "    dependencies:",
    "      notme:",
    "        specifier: ^1",
    "packages:",
    "  '@types/node@20.1.0':",
    "    resolution: {integrity: sha512-x}",
    "  esbuild@0.20.0:",
    "    resolution: {integrity: sha512-y}",
    "    requiresBuild: true",
    "  tar-from-url@https://x.example/t.tgz:",
    "    resolution: {tarball: https://x.example/t.tgz}",
    "snapshots:",
    "  esbuild@0.20.0: {}",
  ].join("\n");
  const r = readProject(project({ "pnpm-lock.yaml": yaml }));
  assert.deepEqual(pick(r), [["npm", "@types/node", "20.1.0", null], ["npm", "esbuild", "0.20.0", null], ["npm", "tar-from-url", null, "X"]]);
  assert.equal(r.entries.find((e) => e.name === "esbuild").installScript, true);
});

test("yarn.lock v1 and Berry", () => {
  const v1 = '# yarn lockfile v1\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.1.0"\n  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.1.0.tgz"\n\nalias@npm:real@^1:\n  version "1.2.0"\n\nlocal@file:../x:\n  version "0.0.1"\n  resolved "file:../x"\n';
  assert.deepEqual(pick(readProject(project({ "yarn.lock": v1 }))), [["npm", "@babel/core", "7.1.0", null], ["npm", "local", null, "X"], ["npm", "real", "1.2.0", null]]);
  const berry = '__metadata:\n  version: 8\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n';
  assert.deepEqual(pick(readProject(project({ "yarn.lock": berry }))), [["npm", "app", null, "X"], ["npm", "lodash", "4.17.21", null]]);
});

test("bun.lock (trailing commas) and a binary bun.lockb note", () => {
  const bun = '{\n  "lockfileVersion": 1,\n  "packages": {\n    "lodash": ["lodash@4.17.21", "", {}, "sha512-x"],\n    "ws": ["ws@workspace:packages/ws"],\n    "g": ["g@github:x/g#abc", {}],\n  },\n}\n';
  assert.deepEqual(pick(readProject(project({ "bun.lock": bun }))), [["npm", "g", null, "X"], ["npm", "lodash", "4.17.21", null], ["npm", "ws", null, "X"]]);
  assert.equal(stripTrailingCommas('{"a": "x,}", "b": [1,2,],}'), '{"a": "x,}", "b": [1,2]}');
  const r = readProject(project({ "bun.lockb": "\u0000binary" }));
  assert.match(r.notes[0].reason, /binary bun lockfile/);
});

test("requirements.txt: pins, ranges, extras, markers, URLs, editable, includes, custom index", () => {
  const dir = project({
    "requirements.txt": "# comment\nrequests==2.31.0 --hash=sha256:abc\nDjango>=4.2,<5 ; python_version >= '3.8'\nuvicorn[standard]~=0.29\n-r more/dev.txt\n-r ../outside.txt\n-e ./local\nhttps://x.example/p.whl\nmypkg @ https://x.example/mypkg.tar.gz\nflask \\\n  ==3.0.0\n",
    "more/dev.txt": "pytest\n-r ../requirements.txt\n",
  });
  const r = readProject(dir);
  assert.deepEqual(pick(r), [
    ["PyPI", "./local", null, "X"], ["PyPI", "Django", null, ">=4.2,<5"], ["PyPI", "flask", "3.0.0", null], ["PyPI", "https://x.example/p.whl", null, "X"], ["PyPI", "mypkg", null, "X"], ["PyPI", "pytest", null, ""], ["PyPI", "requests", "2.31.0", null], ["PyPI", "uvicorn", null, "~=0.29"],
  ]);
  assert.ok(r.notes.some((n) => /outside the folder/.test(n.reason)));
  const custom = readProject(project({ "requirements.txt": "--index-url https://pypi.corp.example/simple\ninternal-lib==1.0\n" }));
  assert.equal(custom.entries[0].notRegistry, "uses a custom package index (--index-url), not PyPI");
});

test("poetry.lock and uv.lock", () => {
  const poetry = '[[package]]\nname = "requests"\nversion = "2.31.0"\n\n[package.dependencies]\nname = "not-a-package"\n\n[[package]]\nname = "private"\nversion = "1.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://pypi.corp.example/simple"\n\n[metadata]\nlock-version = "2.0"\n';
  assert.deepEqual(pick(readProject(project({ "poetry.lock": poetry }))), [["PyPI", "private", null, "X"], ["PyPI", "requests", "2.31.0", null]]);
  const uv = 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n\n[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "corp"\nversion = "1.0"\nsource = { registry = "https://pypi.corp.example/simple" }\n';
  assert.deepEqual(pick(readProject(project({ "uv.lock": uv }))), [["PyPI", "app", null, "X"], ["PyPI", "corp", null, "X"], ["PyPI", "httpx", "0.27.0", null]]);
});

test("hostile input: a file over the size cap is not read", () => {
  const dir = tmp("huge");
  const f = path.join(dir, "package-lock.json");
  fs.writeFileSync(f, "");
  fs.truncateSync(f, MAX_FILE_BYTES + 1); // sparse: no real disk use
  const r = readProject(dir);
  assert.equal(r.entries.length, 0);
  assert.match(r.notes[0].reason, /larger than 64 MB/);
});

test("hostile input: more packages than the cap stops at the cap", () => {
  const packages = { "": {} };
  for (let i = 0; i <= MAX_ENTRIES; i++) packages[`node_modules/p${i}`] = { version: "1.0.0" };
  const r = readProject(project({ "package-lock.json": { lockfileVersion: 3, packages } }));
  assert.equal(r.entries.length, MAX_ENTRIES);
  assert.ok(r.notes.some((n) => /more than 50000 packages/.test(n.reason)));
});

test("hostile input: broken JSON, __proto__ keys, odd unicode and path-like names are kept as data", () => {
  assert.match(readProject(project({ "package-lock.json": "{not json" })).notes[0].reason, /not valid JSON/);
  const lock = '{"lockfileVersion":3,"packages":{"":{},"node_modules/__proto__":{"version":"1.0.0"},"node_modules/constructor":{"version":"1.0.0"},"node_modules/l\u043edash":{"version":"4.17.21"},"node_modules/..%2f..%2fetc":{"version":"1.0.0"},"node_modules/a\u202eb":{"version":"1.0.0"}}}';
  const r = readProject(project({ "package-lock.json": lock }));
  assert.deepEqual(r.entries.map((e) => e.name).sort(), ["..%2f..%2fetc", "__proto__", "a\u202eb", "constructor", "l\u043edash"].sort());
  assert.equal({}.polluted, undefined);
  const yarn = '"\u0435xpress@^4":\n  version "4.0.0"\n';
  assert.equal(readProject(project({ "yarn.lock": yarn })).entries[0].name, "\u0435xpress");
});

test("spec classification, including Windows paths", () => {
  assert.equal(classifyNpmSpec("C:\\Users\\me\\pkg").notRegistry, "local path");
  assert.equal(classifyNpmSpec("..\\pkg").notRegistry, "local path");
  assert.equal(classifyNpmSpec("./pkg.tgz").notRegistry, "local path");
  assert.equal(classifyNpmSpec("^1.2.3").range, "^1.2.3");
  assert.equal(parseRequirement("C:\\wheels\\x-1.0-py3-none-any.whl").notRegistry, "a path or address, not a PyPI name");
  assert.deepEqual(parseRequirement("Requests[socks]==2.31.0"), { name: "Requests", version: "2.31.0", spec: null });
});
