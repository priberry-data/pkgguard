import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { startFakes, npmDoc, pypiDoc, daysAgo, runCli, tmp, project, NOW } from "./helpers.mjs";
import { parseInstall, resolveCommand, spawnPlan, escapeCmdArgument } from "../src/wrap.mjs";

let fakes;
before(async () => {
  fakes = await startFakes({
    npm: { lodash: npmDoc("lodash", { "4.17.21": {} }), "@types/node": npmDoc("@types/node", { "20.1.0": {} }), "fresh-lib": npmDoc("fresh-lib", { "1.0.0": {}, "1.1.0": { time: daysAgo(0.5) } }) },
    pypi: { requests: pypiDoc("requests", { "2.31.0": {} }) },
    osv: { "npm:evil-pkg:*": ["MAL-2026-0001"] },
  });
});
after(async () => { await fakes.close(); });

const names = (p) => p.entries.map((e) => [e.name, e.spec ?? e.version ?? null, !!e.notRegistry]);

test("npm, pnpm and yarn: which packages a command names", () => {
  assert.deepEqual(names(parseInstall("npm", ["install", "lodash@^4", "--save-dev", "@types/node", "--registry=https://registry.npmjs.org/"])), [["lodash", "^4", false], ["@types/node", "latest", false]]);
  assert.deepEqual(names(parseInstall("npm", ["i", "-w", "packages/a", "alias@npm:real@1.0.0", "./local", "user/repo", "git+https://x.example/r.git", "C:\\pkgs\\x.tgz"])), [["real", "1.0.0", false], ["./local", null, true], ["user/repo", null, true], ["git+https://x.example/r.git", null, true], ["C:\\pkgs\\x.tgz", null, true]]);
  assert.equal(parseInstall("npm", ["install"]).mode, "project");
  assert.equal(parseInstall("npm", ["ci"]).mode, "project");
  assert.equal(parseInstall("npm", ["run", "build"]).mode, "pass");
  assert.equal(parseInstall("npm", ["--version"]).mode, "pass");
  assert.deepEqual(names(parseInstall("pnpm", ["add", "-D", "lodash", "--filter", "web"])), [["lodash", "latest", false]]);
  assert.deepEqual(names(parseInstall("yarn", ["global", "add", "lodash@4"])), [["lodash", "4", false]]);
  assert.equal(parseInstall("yarn", []).mode, "project");
  // Install verbs are never passed through unread.
  assert.deepEqual(names(parseInstall("pnpm", ["install", "lodash"])), [["lodash", "latest", false]]);
  assert.deepEqual(names(parseInstall("pnpm", ["i", "lodash"])), [["lodash", "latest", false]]);
  assert.equal(parseInstall("yarn", ["upgrade"]).mode, "project");
  assert.equal(parseInstall("pnpm", ["add"]).mode, "project");
  assert.equal(parseInstall("npm", ["update"]).mode, "project");
  const custom = parseInstall("npm", ["install", "corp-lib", "--registry", "https://npm.corp.example/"]);
  assert.equal(custom.customRegistry, "https://npm.corp.example/");
  assert.ok(custom.entries.every((e) => e.notRegistry));
});

test("pip and uv: names, extras, -r files, editable, custom index", () => {
  const p = parseInstall("pip", ["install", "-U", "requests[socks]==2.31.0", "Django>=4", "-r", "req.txt", "-e", ".", "--index-url=https://pypi.org/simple"], "/w");
  assert.deepEqual(names(p), [["requests", "2.31.0", false], ["Django", ">=4", false], [".", null, true]]);
  assert.deepEqual(p.requirementFiles, [path.resolve("/w", "req.txt")]);
  assert.deepEqual(parseInstall("pip", ["install", "-rreq.txt"], "/w").requirementFiles, [path.resolve("/w", "req.txt")]);
  assert.equal(parseInstall("pip", ["list"]).mode, "pass");
  assert.ok(parseInstall("pip", ["install", "x", "-i", "https://pypi.corp.example/simple"]).entries[0].notRegistry);
  assert.deepEqual(names(parseInstall("uv", ["add", "httpx", "--dev"])), [["httpx", "", false]]);
  assert.deepEqual(names(parseInstall("uv", ["pip", "install", "requests==2.31.0"])), [["requests", "2.31.0", false]]);
  assert.equal(parseInstall("uv", ["sync"]).mode, "project");
  const sync = parseInstall("uv", ["pip", "sync", "requirements.txt"], "/w");
  assert.deepEqual([sync.mode, sync.entries, sync.requirementFiles], ["named", [], [path.resolve("/w", "requirements.txt")]]);
  assert.equal(parseInstall("uv", ["run", "pytest"]).mode, "pass");
});

// A fake installer that writes the arguments it got to a file, and exits 7.
function fakeTool(name) {
  const bin = tmp("bin");
  const record = path.join(bin, "argv.json");
  const js = `const fs=require("fs");fs.writeFileSync(${JSON.stringify(record)},JSON.stringify(process.argv.slice(2)));process.exit(7);`;
  fs.writeFileSync(path.join(bin, name), `#!${process.execPath}\n${js}\n`, { mode: 0o755 });
  return { bin, record, PATH: `${bin}${path.delimiter}${process.env.PATH}` };
}

const posixOnly = process.platform === "win32" ? { skip: "fake installers are POSIX scripts" } : {};

test("wrap passes the arguments through exactly and returns the tool's exit code", posixOnly, async () => {
  const t = fakeTool("npm");
  const args = ["install", "lodash@4.17.21", "--save-exact", "--prefix", "it's \"quoted\" ünïcode ✓", "--otp", "$HOME a;b|c&d `x`", "--tag=", "--loglevel", ""];
  const r = await runCli(["wrap", "--now", new Date(NOW).toISOString(), "npm", "--", ...args], { env: { ...fakes.env, PATH: t.PATH, PKGGUARD_CACHE_DIR: tmp("c") } });
  assert.equal(r.code, 7, r.stderr);
  assert.deepEqual(JSON.parse(fs.readFileSync(t.record, "utf8")), args);
});

test("wrap refuses malware, made-up and brand-new packages, and runs nothing", posixOnly, async () => {
  for (const spec of ["evil-pkg", "made-up-pkg-zz", "fresh-lib", "lodahs"]) {
    const t = fakeTool("npm");
    const r = await runCli(["wrap", "--now", new Date(NOW).toISOString(), "npm", "--", "install", spec], { env: { ...fakes.env, PATH: t.PATH, PKGGUARD_CACHE_DIR: tmp("c") } });
    assert.equal(r.code, 1, spec);
    assert.match(r.stderr, /Package Guard stopped this npm command/);
    assert.ok(!fs.existsSync(t.record), `${spec}: the installer must not run`);
  }
});

test("wrap: --dry-run, pass-through commands, pip -r files, and unchecked packages", posixOnly, async () => {
  const now = ["--now", new Date(NOW).toISOString()];
  const t = fakeTool("pip");
  const env = { ...fakes.env, PATH: t.PATH, PKGGUARD_CACHE_DIR: tmp("c") };
  const dry = await runCli(["wrap", "--dry-run", ...now, "pip", "install", "requests==2.31.0"], { env });
  assert.equal(dry.code, 0);
  assert.match(dry.stderr, /would run/);
  assert.ok(!fs.existsSync(t.record));
  assert.equal((await runCli(["wrap", "pip", "--", "list"], { env })).code, 7);
  const dir = project({ "req.txt": "reqeusts==1.0\n" });
  const viaFile = await runCli(["wrap", ...now, "pip", "--", "install", "-r", "req.txt"], { env, cwd: dir });
  assert.equal(viaFile.code, 1);
  assert.match(viaFile.stderr, /Instead: requests/);
  // Offline with nothing cached: refused unless --allow-unchecked.
  const off = await runCli(["wrap", "--offline", ...now, "pip", "install", "requests"], { env: { ...env, PKGGUARD_CACHE_DIR: tmp("empty") } });
  assert.equal(off.code, 1);
  assert.match(off.stderr, /could not be checked/);
  const allowed = await runCli(["wrap", "--offline", "--allow-unchecked", ...now, "pip", "install", "requests"], { env: { ...env, PKGGUARD_CACHE_DIR: tmp("empty") } });
  assert.equal(allowed.code, 7);
});

test("wrap: bare npm install checks the project's lockfile", posixOnly, async () => {
  const t = fakeTool("npm");
  const dir = project({ "package-lock.json": { lockfileVersion: 3, packages: { "": {}, "node_modules/evil-pkg": { version: "1.0.0" } } } });
  const r = await runCli(["wrap", "npm", "install"], { env: { ...fakes.env, PATH: t.PATH, PKGGUARD_CACHE_DIR: tmp("c") }, cwd: dir });
  assert.equal(r.code, 1);
  assert.match(r.stderr, /MAL-2026-0001/);
});

test("wrap: unknown tools, a missing tool, and a loop are usage errors", async () => {
  assert.equal((await runCli(["wrap", "curl", "--", "x"])).code, 2);
  assert.equal((await runCli(["wrap"])).code, 2);
  const r = await runCli(["wrap", "npm", "--", "run", "x"], { env: { PATH: tmp("nobin") } });
  assert.equal(r.code, 127);
  assert.match(r.stderr, /npm was not found on PATH/);
  assert.equal((await runCli(["wrap", "npm", "--", "run", "x"], { env: { PKGGUARD_WRAP_DEPTH: "5" } })).code, 2);
});

test("Windows: PATHEXT lookup and cmd.exe quoting for .cmd shims", () => {
  const files = new Set(["C:\\Program Files\\nodejs\\npm.cmd", "C:\\Python312\\Scripts\\pip.exe"]);
  const env = { Path: "C:\\nowhere;C:\\Program Files\\nodejs;C:\\Python312\\Scripts", PATHEXT: ".COM;.EXE;.BAT;.CMD", ComSpec: "C:\\Windows\\system32\\cmd.exe" };
  const npm = resolveCommand("npm", env, "win32", (f) => files.has(f));
  assert.equal(npm, "C:\\Program Files\\nodejs\\npm.cmd");
  const pip = resolveCommand("pip", env, "win32", (f) => files.has(f));
  assert.equal(pip, "C:\\Python312\\Scripts\\pip.exe");
  assert.equal(resolveCommand("uv", env, "win32", (f) => files.has(f)), null);
  assert.deepEqual(spawnPlan(pip, ["install", "x y"], "win32", env), [pip, ["install", "x y"], {}]);
  const [file, args, opts] = spawnPlan("C:\\Program Files\\nodejs\\npm.cmd", ["install", "a b", 'q"x', "100%", "x&calc"], "win32", env);
  assert.equal(file, "C:\\Windows\\system32\\cmd.exe");
  assert.deepEqual(args.slice(0, 3), ["/d", "/s", "/c"]);
  assert.equal(args[3], '"C:\\Program^ Files\\nodejs\\npm.cmd ^"install^" ^"a^ b^" ^"q\\^"x^" ^"100^%^" ^"x^&calc^""');
  assert.deepEqual(opts, { windowsVerbatimArguments: true });
  assert.equal(escapeCmdArgument("C:\\dir\\"), '^"C:\\dir\\\\^"');
});
