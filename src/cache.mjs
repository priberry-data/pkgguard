// A small file cache in the user's cache folder. Each entry is one JSON file named by the SHA-256 of its key, written
// to a temp file first and then renamed, so a crash never leaves half a file. Entries carry the time they were
// stored; online runs use them only while they are younger than the TTL; offline runs use whatever is there.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

export function defaultCacheDir(env = process.env, platform = process.platform, home = os.homedir()) {
  if (env.PKGGUARD_CACHE_DIR) return env.PKGGUARD_CACHE_DIR;
  if (platform === "win32") return path.win32.join(env.LOCALAPPDATA || path.win32.join(home, "AppData", "Local"), "pkgguard", "Cache");
  if (platform === "darwin") return path.posix.join(home, "Library", "Caches", "pkgguard");
  return path.posix.join(env.XDG_CACHE_HOME || path.posix.join(home, ".cache"), "pkgguard");
}

export class Cache {
  constructor(dir) {
    this.dir = dir;
  }
  file(key) {
    return path.join(this.dir, crypto.createHash("sha256").update(key).digest("hex").slice(0, 40) + ".json");
  }
  // Returns { value, storedAt } or null. With offline=true any age is accepted.
  get(key, { ttlMs, now, offline = false }) {
    let raw;
    try {
      raw = fs.readFileSync(this.file(key), "utf8");
    } catch {
      return null;
    }
    let e;
    try {
      e = JSON.parse(raw);
    } catch {
      return null;
    }
    if (!e || e.key !== key || typeof e.storedAt !== "number") return null;
    if (!offline && (now - e.storedAt > ttlMs || e.storedAt > now + 60_000)) return null;
    return { value: e.value, storedAt: e.storedAt };
  }
  set(key, value, now) {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      const f = this.file(key);
      const tmp = `${f}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({ key, storedAt: now, value }));
      fs.renameSync(tmp, f);
    } catch {
      // A cache that can't be written only makes the next run slower.
    }
  }
}
