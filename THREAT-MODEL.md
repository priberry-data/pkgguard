# Package Guard threat model (0.3.0)

## What it protects

A developer's machine, and a coding agent's sandbox, at the moment a package is about to be installed. Installing an
npm or PyPI package runs its code with the user's access (install scripts, `setup.py`, the first import), so a bad
package reaches SSH keys, cloud tokens and `.env` files before anyone looks at it.

## Attacks it looks for

| Attack | How Package Guard notices | Gaps |
|---|---|---|
| Known malware | OSV.dev `MAL-` advisory for the exact version; npm's "security holding" placeholder | Malware not yet reported to OSV. Malware reported under a non-`MAL-` id (some old GitHub advisories) shows only as `other-advisories`. |
| Made-up names (slopsquatting) | 404 from the registry | Once an attacker registers the name, it exists: then only `too-new`, `lookalike-name` and OSV can catch it. |
| Typosquats and lookalikes | Edit distance 1-2 from a popular list, lookalike characters, separators, scopes | Only names near the built-in lists (about 500 per registry). A genuine package on the exception list could itself be taken over: the malware, age and script checks are what catch that. |
| Hijacked releases | `too-new` (default 2 days), deprecation/yank notes that say "compromised" | A hijack older than `--min-age` that nobody has reported. |
| Install-time code | npm `preinstall` / `install` / `postinstall` flag | Python builds from source (`setup.py`) are not flagged. |

## Package Guard's own risks, and what stops them

### PG-1. It must never run package code
It never downloads tarballs, wheels or sdists. It reads JSON metadata only. `wrap` runs the user's own installer,
after the check, with the user's own arguments; that installer then does what it always does.

### PG-2. Network only to three hosts
All requests go through `guardedFetch` in `src/net.mjs`:
- https only, default port, no user name or password, host exactly `api.osv.dev`, `registry.npmjs.org` or `pypi.org`;
- GET only, except `POST https://api.osv.dev/v1/querybatch` with no query string;
- redirects are followed by hand (at most 3) and every hop is checked again; a redirect to another host, to http,
  or a POST redirect other than 307/308, is refused;
- one time limit covers the connection and the whole body; the body is capped while it streams (and up front by
  Content-Length): 64 MB for full npm package documents, 32 MB for abbreviated npm documents, PyPI and OSV, 4 MB
  for single versions;
- a test (`tests/net.test.mjs`) fails if any other source file calls `fetch` or imports `node:http`, `https`, `net`,
  `tls`, `dgram` or `dns`.

### PG-3. The test transport is not a way around PG-2
`PKGGUARD_TEST_TRANSPORT` lets the tests send an allowed host's requests to a server on 127.0.0.1. It only accepts the
three allowed hosts as keys and only `http://127.0.0.1`, `[::1]` or `localhost` with no path as targets; anything
else is an error (exit 2), not ignored. The allow-list is checked on the real address before the transport is used,
and redirects resolve against the real address. Every report says when it is on ("Test transport on"). Someone who
can set environment variables for your shell can already run any program as you, so this gives them nothing new.

### PG-4. Names from files are attacker-controlled
A lockfile in a cloned repo is untrusted. Names must pass the registry's own rules (npm:
`validate-npm-package-name` rules with old capital letters allowed; PyPI: the name-normalization spec) before they
go into any address, and are then URL-encoded (`@scope%2fname`). Names that fail, including non-ASCII lookalikes
and `../` paths, become a `bad-name` finding and are never sent. Parsed objects use `Object.entries`, so keys like
`__proto__` stay data.

### PG-5. Private names stay private
Packages resolved from git, a path, an address, a workspace, another registry (lockfile `resolved` addresses), or a
command with `--registry` / `--index-url`, are "not checked" and their names are not sent to the public hosts.
One exception: addresses in Lovable's cache of the public npm registry (`https://<region>-npm.pkg.dev/lovable-core-prod/
sandbox-npm-cache/`, matched from the start of the address) are public packages, so their names are looked up on npm.
Names under `@lovable.dev/` that npm doesn't have are "not checked", not "made up". Gap: the cached file isn't compared
with npm's.
Gap: a private registry set only in `.npmrc` or `pip.conf` is not read, so names from a `package.json` without a
lockfile are looked up on the public registries. Said in the README.

### PG-6. Registry and file text is untrusted
Deprecation and yank notes are written by package authors, including attackers, and "not checked" reasons and notes
can quote lockfile text (include paths, version protocols). All of it is stripped of control,
bidi and zero-width characters and cut to one line (160 characters for registry notes, 200 for reasons), and always shown inside quotes after "The
registry's note reads:". Names in output have non-ASCII characters shown as `\u{...}`. OSV ids must match
`[A-Za-z0-9._:-]{1,80}`.

### PG-7. Hostile files
Every file is size-checked before it is read (64 MB) and a project stops at 50,000 packages, with a note. YAML and
TOML are read by narrow line readers that evaluate nothing. `-r` includes in requirements files must stay inside
the folder, at most 5 deep, and cycles are skipped.

### PG-8. Failing open
A failed lookup is "not checked", never "nothing found". `wrap` refuses when a registry package couldn't be checked,
unless `--allow-unchecked`; `check` exits 3. Only a 404 counts as "not on the registry"; timeouts, 5xx and 429
don't. OSV answers that are paged (`next_page_token`) are followed for up to 10 pages; past that, or on any OSV
error, the malware check is "not done" for the whole batch and nothing partial is cached. Install verbs `wrap`
can't read (`yarn upgrade` with no names) check the project instead of passing through. The settings for the
Claude Code hook have `"onFailure": "block"`, so a hook that times out stops the install instead of letting it run. The hook
never passes the agent's text to a shell: it splits the command itself and starts Package Guard's own file with Node.
Skipping the full npm document for quiet packages is sound: a version can't be newer than the package's last
change, and that time comes from the same registry answer.

### PG-9. Running the real tool
`wrap` finds the tool on PATH itself and runs it with `shell: false` and the arguments unchanged. On Windows, `.cmd`
and `.bat` shims (npm, pnpm, yarn) need `cmd.exe`; the arguments are quoted the way `cross-spawn` does it (C runtime
quoting, then `^` before each `cmd.exe` meta character), unit-tested but not yet run on real Windows. A
`PKGGUARD_WRAP_DEPTH` counter stops a loop when a tool on PATH calls pkgguard again (refused at depth 5).

### PG-10. Cache poisoning
The cache is in the user's own cache folder, written atomically (temp file, rename), one file per key named by its
SHA-256. Anyone who can write there can already run code as the user. Entries dated in the future are ignored online.

### PG-11. Our own name
The unscoped name `pkgguard` isn't ours (free when checked, 22 Dec 2026), so anyone could register it. The README says a `pkgguard` on npm
today is not ours. The name should be reserved before docs tell people to install it from npm.

### PG-12. Words
Output never calls a package safe, secure, guaranteed or certified, or "clean". A test checks the text, JSON, SARIF,
help and setup output for those words.

## Out of scope for 0.3.0

Reading package contents (static analysis of tarballs), maintainer and download-count signals, `npx`/`bunx`/`pipx`,
`pyproject.toml` without a lockfile, and an always-on proxy or registry mirror.
