import { test } from "node:test";
import assert from "node:assert/strict";
import "./helpers.mjs";
import { satisfies, pickNpmVersion, pickPypiVersion, parsePep440, comparePep440 } from "../src/versions.mjs";
import { findLookalike, editDistance, skeleton, isPopular, POPULAR_SOURCES } from "../src/typosquat.mjs";
import { validNpmName, validPypiName, cleanText, npmPath, normalizePypi } from "../src/names.mjs";

test("npm ranges", () => {
  const yes = [["1.2.3", "^1.0.0"], ["1.9.9", "~1.9.0"], ["0.2.5", "^0.2.1"], ["2.0.0", ">=1.0.0 <3"], ["1.5.0", "1.x"], ["1.5.0", "1"], ["3.0.0", "1.x || >=3"], ["1.2.3", "1.0.0 - 1.3"], ["1.0.0-beta.2", ">=1.0.0-beta.1"], ["5.0.0", "*"]];
  const no = [["2.0.0", "^1.0.0"], ["0.3.0", "^0.2.1"], ["0.0.4", "^0.0.3"], ["1.10.0", "~1.9.0"], ["2.0.0-rc.1", "^1.0.0"], ["2.0.0-rc.1", ">=1.0.0"], ["1.4.0", "1.0.0 - 1.3"]];
  for (const [v, r] of yes) assert.ok(satisfies(v, r), `${v} ${r}`);
  for (const [v, r] of no) assert.ok(!satisfies(v, r), `${v} !${r}`);
});

test("npm picks the latest tag when it fits, else the highest fit", () => {
  const vs = ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0-beta.0"];
  assert.deepEqual(pickNpmVersion("^1.0.0", vs, { latest: "2.0.0" }), { version: "1.2.0", how: "highest version in the range" });
  assert.deepEqual(pickNpmVersion("^1.0.0", vs, { latest: "1.1.0" }), { version: "1.1.0", how: "latest tag fits the range" });
  assert.deepEqual(pickNpmVersion("beta", vs, { latest: "2.0.0", beta: "2.1.0-beta.0" }), { version: "2.1.0-beta.0", how: "tag beta" });
  assert.equal(pickNpmVersion("^9", vs, { latest: "2.0.0" }), null);
});

test("PEP 440 ordering and pip-like picks", () => {
  const order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1"];
  for (let i = 1; i < order.length; i++) assert.equal(comparePep440(parsePep440(order[i - 1]), parsePep440(order[i])), -1, order[i]);
  const vs = [{ version: "1.0" }, { version: "1.5" }, { version: "2.0", yanked: true }, { version: "2.1b1" }, { version: "1.9" }];
  assert.equal(pickPypiVersion("", vs).version, "1.9");
  assert.equal(pickPypiVersion(">=1.0,<1.6", vs).version, "1.5");
  assert.equal(pickPypiVersion("~=1.0", vs).version, "1.9");
  assert.equal(pickPypiVersion("==2.0", vs).version, "2.0"); // an exact pin still picks a yanked version, as pip does
  assert.equal(pickPypiVersion("==1.*", vs).version, "1.9");
  assert.equal(pickPypiVersion(">=2.1b1", vs).version, "2.1b1");
});

test("name rules, path encoding and PyPI normalizing", () => {
  assert.ok(validNpmName("@types/node") && validNpmName("JSONStream") && validNpmName("lodash.merge"));
  for (const bad of ["../etc", "a/b/c", "@s/../x", ".hidden", "_x", "l\u043edash", "a b", "", "x".repeat(215)]) assert.ok(!validNpmName(bad), bad);
  assert.ok(validPypiName("Django") && validPypiName("zope.interface") && !validPypiName("-x") && !validPypiName("re\u0071uests\u200b"));
  assert.equal(npmPath("@types/node"), "@types%2Fnode");
  assert.equal(normalizePypi("Python_Dateutil"), "python-dateutil");
});

test("registry text is cleaned of control, bidi and zero-width characters", () => {
  assert.equal(cleanText("use \u202ex\u202c\u200b now\n\u001b[31mred"), "use x now [31mred");
  assert.equal(cleanText("x".repeat(500)).length, 160);
});

test("lookalike names: edits, characters, separators, scopes", () => {
  assert.deepEqual(findLookalike("npm", "expresss"), { target: "express", kind: "edit", distance: 1 });
  assert.deepEqual(findLookalike("npm", "lodahs"), { target: "lodash", kind: "edit", distance: 1 });
  assert.equal(findLookalike("npm", "l0dash").target, "lodash");
  assert.equal(findLookalike("npm", "l\u043edash").kind, "lookalike");
  assert.equal(findLookalike("npm", "crossenv").kind, "separators");
  assert.equal(findLookalike("npm", "@typos/node").target, "@types/node");
  assert.equal(findLookalike("npm", "types-node").kind, "scope");
  assert.equal(findLookalike("npm", "@types/nodee").target, "@types/node");
  assert.equal(findLookalike("PyPI", "reqeusts").target, "requests");
  assert.equal(findLookalike("PyPI", "python_dateutil"), null); // same name after normalizing
  // Popular names are never flagged against each other, and short names are left alone.
  assert.ok(isPopular("npm", "preact") && findLookalike("npm", "preact") === null);
  assert.equal(findLookalike("npm", "qs2"), null);
  assert.equal(findLookalike("npm", "my-own-unrelated-tool"), null);
  assert.equal(editDistance("abcd", "abdc"), 1);
  assert.equal(skeleton("rnicrosoft"), skeleton("microsoft"));
  assert.match(POPULAR_SOURCES.npm, /api\.npmjs\.org/);
  assert.match(POPULAR_SOURCES.PyPI, /top-pypi-packages/);
});
