// The Claude Code hook (`pkgguard hook`) and the lines `pkgguard setup` prints, run in the shells they are for, through the
// command files npm itself makes (on Windows: pkgguard, pkgguard.cmd and pkgguard.ps1).
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { ROOT, tmp } from "./helpers.mjs";
import { installs, runHook } from "../src/hook.mjs";
import { setupText } from "../src/setup.mjs";

const isWin = process.platform === "win32";
const log = path.join(tmp("log"), "calls.jsonl");
const calls = () => { const l = fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").map((x) => JSON.parse(x)) : []; fs.rmSync(log, { force: true }); return l; };
let bins; // the folder a global npm install puts pkgguard in
let fake;

before(() => {
  // A stand-in package that writes down its arguments and refuses "bad" ones, installed by the real npm.
  const pkg = tmp("fake");
  fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name: "pkgguard-fake", version: "1.0.0", bin: { pkgguard: "f.js" } }));
  fake = path.join(pkg, "f.js");
  fs.writeFileSync(fake, `#!/usr/bin/env node\nconst a=process.argv.slice(2);require("fs").appendFileSync(${JSON.stringify(log)},JSON.stringify({a,cwd:process.cwd()})+"\\n");if(a.some(x=>x.includes("bad"))){process.stderr.write("refused: "+a.join(" "));process.exit(1)}\n`);
  const prefix = tmp("prefix");
  const r = spawnSync("npm", ["install", "-g", "--offline", "--no-audit", "--no-fund", "--prefix", prefix, pkg], { encoding: "utf8", shell: isWin });
  assert.equal(r.status, 0, r.stderr);
  bins = isWin ? prefix : path.join(prefix, "bin");
});

const hook = (command, extra = {}) => runHook(JSON.stringify({ tool_name: "Bash", tool_input: { command }, ...extra }), fake);
const has = (sh) => !spawnSync(sh, isWin ? ["-NoProfile", "-Command", "exit 0"] : ["-c", "exit 0"]).error;

test("hook: install commands are checked, redirections dropped, others ignored", () => {
  for (const c of ["npm install lodash 2>&1 | tail -5", "npm i lodash > /dev/null && echo ok", "pnpm add lodash &> log.txt", "echo hi; ls -la; git status"]) assert.equal(hook(c).code, 0);
  assert.deepEqual(calls().map((c) => c.a), [
    ["wrap", "--dry-run", "npm", "--", "install", "lodash"],
    ["wrap", "--dry-run", "npm", "--", "i", "lodash"],
    ["wrap", "--dry-run", "pnpm", "--", "add", "lodash"],
  ]);
});

test("hook: a refused install blocks with exit 2 and the reason; anything unreadable is no decision", () => {
  const r = hook('cd app && FOO=1 sudo python3 -m pip install "bad-pkg==1.0"');
  assert.equal(r.code, 2);
  assert.match(r.message, /refused: wrap --dry-run pip -- install bad-pkg==1\.0/);
  for (const s of ["not json at all", "null", "{}", '{"tool_input":{"command":5}}']) assert.equal(runHook(s, fake).code, 0);
  calls();
});

test("hook: it runs in the folder of the command, following a plain cd", () => {
  const dir = fs.realpathSync(tmp("proj"));
  fs.mkdirSync(path.join(dir, "app"));
  hook("npm ci && cd app && npm ci && cd nowhere && npm ci", { cwd: dir });
  assert.deepEqual(calls().map((c) => fs.realpathSync(c.cwd)), [dir, path.join(dir, "app"), path.join(dir, "app")]);
});

test("hook: Windows paths and PowerShell's own escape sign", () => {
  const f = (line) => installs(line, { cwd: ROOT, powershell: true }).map(({ tool, args }) => [tool, ...args]);
  assert.deepEqual(f("C:\\tools\\npm.cmd install lodash; py -m pip install -r reqs\\dev.txt"), [["npm", "install", "lodash"], ["pip", "install", "-r", "reqs\\dev.txt"]]);
  // Nothing in the command reaches a shell: the arguments arrive as they were written.
  hook('npm install "a & calc" "x%PATH%" "l@^4"');
  assert.deepEqual(calls()[0].a.slice(4), ["install", "a & calc", "x%PATH%", "l@^4"]);
});

test("hook: the command in our guide works as written, and the settings are valid", () => {
  const doc = fs.readFileSync(path.join(ROOT, "docs", "claude-code-hook.md"), "utf8").replace(/\r\n/g, "\n");
  const h = JSON.parse(/```json\n([\s\S]*?)```/.exec(doc)[1]).hooks.PreToolUse[0];
  assert.match("PowerShell", new RegExp(`^(${h.matcher})$`));
  // The real pkgguard, started the way Claude Code does: the command string, through a shell, with the call on stdin.
  const real = tmp("real");
  const r0 = spawnSync("npm", ["install", "-g", "--offline", "--no-audit", "--no-fund", "--prefix", real, ROOT], { encoding: "utf8", shell: isWin });
  assert.equal(r0.status, 0, r0.stderr);
  const env = withPath(isWin ? real : path.join(real, "bin"));
  // Nothing answers at port 9, so the package can't be checked and the install must be stopped.
  Object.assign(env, { PKGGUARD_CACHE_DIR: tmp("cache"), PKGGUARD_TEST_TRANSPORT: JSON.stringify({ "registry.npmjs.org": "http://127.0.0.1:9", "api.osv.dev": "http://127.0.0.1:9", "pypi.org": "http://127.0.0.1:9" }) });
  const call = (command) => JSON.stringify({ tool_name: "Bash", tool_input: { command } });
  const shells = isWin ? [["bash", ["-c"], "$?"], ["powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"], "$LASTEXITCODE"], ["pwsh.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"], "$LASTEXITCODE"]] : [["/bin/sh", ["-c"], "$?"]];
  for (const [sh, a, code] of shells) {
    const run = (command) => spawnSync(sh, [...a, `${h.hooks[0].command}; exit ${code}`], { input: call(command), encoding: "utf8", env });
    const ok = run("git status");
    assert.equal(ok.status, 0, `${sh}: ${ok.stdout}${ok.stderr}`);
    const no = run("npm install zz-made-up-zz");
    assert.equal(no.status, 2, `${sh}: ${no.stdout}${no.stderr}`);
    assert.match(no.stderr, /Package Guard stopped this npm command/, sh);
  }
});

const withPath = (dir) => { const env = { ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}` }; delete env.Path; return env; };

// A few lines typed after the printed setup, in the real shell. "pkgguard" is the stand-in.
const TYPED = "npm install -D lodash@^4\npip install 'requests>=2,<3'\nnpm run build '--' --watch\n";
const WANT = [["npm", "--", "install", "-D", "lodash@^4"], ["pip", "--", "install", "requests>=2,<3"], ["npm", "--", "run", "build", "--", "--watch"]];
for (const [name, shell, args, ext] of isWin
  ? [["powershell", "powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"], "ps1"], ["pwsh", "pwsh.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"], "ps1"]]
  : [["bash", "bash", ["-O", "expand_aliases"], "sh"], ["zsh", "zsh", ["-f", "-o", "aliases"], "sh"], ["fish", "fish", ["--no-config"], "fish"], ["pwsh", "pwsh", ["-NoProfile", "-File"], "ps1"]]) {
  test(`setup: the lines for ${name} pass every argument on unchanged`, { skip: has(shell) ? false : `${shell} is not on this computer` }, () => {
    const f = path.join(tmp("sh"), `profile.${ext}`);
    fs.writeFileSync(f, `${setupText(name).split("\n").filter((l) => /^(alias|function|#) ?/.test(l)).join("\n")}\n${TYPED}`);
    const r = spawnSync(shell, [...args, f], { encoding: "utf8", env: withPath(bins) });
    assert.deepEqual(calls().map((c) => c.a), WANT.map((w) => ["wrap", ...w]), r.stdout + r.stderr);
  });
}

test("wrap: npm, started through npm's own command files, gets every argument unchanged", () => {
  const pkg = tmp("fakenpm");
  fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name: "npm-fake", version: "1.0.0", bin: { npm: "f.js" } }));
  fs.writeFileSync(path.join(pkg, "f.js"), `#!/usr/bin/env node\nrequire("fs").appendFileSync(${JSON.stringify(log)},JSON.stringify({a:process.argv.slice(2)})+"\\n");process.exit(7)\n`);
  const prefix = tmp("npmprefix");
  const r = spawnSync("npm", ["install", "-g", "--offline", "--no-audit", "--no-fund", "--prefix", prefix, pkg], { encoding: "utf8", shell: isWin });
  assert.equal(r.status, 0, r.stderr);
  const args = ["run", "x", "--", "a b", "l@^4", "a&b", "n>=2,<3", "%PATH%", "!x!", "c:\\dir\\", "(p)", ""];
  const w = spawnSync(process.execPath, [path.join(ROOT, "bin", "pkgguard.mjs"), "wrap", "npm", "--", ...args], { encoding: "utf8", env: withPath(isWin ? prefix : path.join(prefix, "bin")) });
  assert.equal(w.status, 7, w.stdout + w.stderr);
  assert.deepEqual(calls().map((c) => c.a), [args]);
});
