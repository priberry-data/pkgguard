#!/usr/bin/env node
// Runs the Package Guard tests with a throwaway home: HOME, USERPROFILE, LOCALAPPDATA, the XDG folders, TMPDIR and
// GIT_CONFIG_GLOBAL point into a new temp folder, GIT_CONFIG_NOSYSTEM=1, and nothing else of ours is passed on.
// tests/helpers.mjs refuses to run without this. The tests reach only servers they start on 127.0.0.1.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "pkgguard-test-home-"));
for (const d of [".config", ".local/share", ".cache", ".local/state", "tmp", "AppData/Local"]) fs.mkdirSync(path.join(home, d), { recursive: true });
fs.writeFileSync(path.join(home, ".gitconfig"), "");
const env = {
  PATH: process.env.PATH,
  HOME: home,
  USERPROFILE: home,
  LOCALAPPDATA: path.join(home, "AppData/Local"),
  XDG_CONFIG_HOME: path.join(home, ".config"),
  XDG_DATA_HOME: path.join(home, ".local/share"),
  XDG_CACHE_HOME: path.join(home, ".cache"),
  XDG_STATE_HOME: path.join(home, ".local/state"),
  GIT_CONFIG_GLOBAL: path.join(home, ".gitconfig"),
  GIT_CONFIG_NOSYSTEM: "1",
  TMPDIR: path.join(home, "tmp"),
  PKGGUARD_TEST_HOME: home,
  ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot, ComSpec: process.env.ComSpec, PATHEXT: process.env.PATHEXT } : {}),
  ...(process.env.CI ? { CI: process.env.CI } : {}),
};
const files = process.argv.slice(2).length ? process.argv.slice(2) : fs.readdirSync(path.join(ROOT, "tests")).filter((f) => f.endsWith(".test.mjs")).sort().map((f) => path.join("tests", f));
const r = spawnSync(process.execPath, ["--test", "--test-concurrency=1", ...files], { cwd: ROOT, env, stdio: "inherit" });
fs.rmSync(home, { recursive: true, force: true });
process.exit(r.status ?? 1);
