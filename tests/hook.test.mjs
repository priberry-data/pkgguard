// Runs the Claude Code hook script from docs/claude-code-hook.md, with a fake pkgguard on PATH.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { ROOT, tmp } from "./helpers.mjs";

const posixOnly = process.platform === "win32" ? { skip: "the fake pkgguard is a POSIX script" } : {};

function setup() {
  const dir = tmp("hook");
  const doc = fs.readFileSync(path.join(ROOT, "docs", "claude-code-hook.md"), "utf8");
  const code = /```js\n([\s\S]*?)```/.exec(doc)[1];
  fs.writeFileSync(path.join(dir, "hook.mjs"), code);
  const log = path.join(dir, "calls.jsonl");
  // The fake refuses (exit 1) when any argument contains "bad".
  fs.writeFileSync(path.join(dir, "pkgguard"), `#!${process.execPath}\nconst a=process.argv.slice(2);require("fs").appendFileSync(${JSON.stringify(log)},JSON.stringify(a)+"\\n");if(a.some(x=>x.includes("bad"))){process.stderr.write("refused: "+a.join(" "));process.exit(1)}\n`, { mode: 0o755 });
  const run = (command) => new Promise((resolve) => {
    const child = execFile(process.execPath, [path.join(dir, "hook.mjs")], { env: { ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}` } }, (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stderr }));
    child.stdin.end(JSON.stringify({ tool_name: "Bash", tool_input: { command } }));
  });
  const calls = () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : []);
  return { run, calls, log };
}

test("hook: install commands are checked, redirections dropped, others ignored", posixOnly, async () => {
  const h = setup();
  assert.equal((await h.run("npm install lodash 2>&1 | tail -5")).code, 0);
  assert.equal((await h.run("npm i lodash > /dev/null && echo ok")).code, 0);
  assert.equal((await h.run("pnpm add lodash &> log.txt")).code, 0);
  assert.equal((await h.run("echo hi; ls -la; git status")).code, 0);
  assert.deepEqual(h.calls(), [
    ["wrap", "--dry-run", "npm", "--", "install", "lodash"],
    ["wrap", "--dry-run", "npm", "--", "i", "lodash"],
    ["wrap", "--dry-run", "pnpm", "--", "add", "lodash"],
  ]);
});

test("hook: a refused install blocks the call with exit 2 and the reason", posixOnly, async () => {
  const h = setup();
  const r = await h.run('cd app && FOO=1 sudo python3 -m pip install "bad-pkg==1.0"');
  assert.equal(r.code, 2);
  assert.match(r.stderr, /refused: wrap --dry-run pip -- install bad-pkg==1\.0/);
  assert.equal((await h.run("not json at all")).code, 0);
});
