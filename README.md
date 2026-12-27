# Package Guard

**Is that package real, and is it the one you meant? Package Guard checks npm and PyPI packages before they are
installed: known malware, names that don't exist, lookalike names, versions published hours ago, install scripts
and compromise notices.**

```bash
npx @priberry/pkgguard check
```

The package is `@priberry/pkgguard` and the command is `pkgguard`. Only the `@priberry` scope is ours: an unscoped
`pkgguard` package on npm is not.

Coding assistants (Claude Code, Cursor, Lovable, Bolt) install packages on their own. Sometimes they half-remember a
name, or invent one that sounds right. An attacker who registers that name gets their code run on your machine
("slopsquatting"). Others publish lookalikes of popular names (typosquatting), or take over a real package and push a
bad version that is pulled again within days. Package Guard looks for all of these before the install runs.

It reads the registries' public data. It never downloads or runs any package code. No account, no telemetry.

## What it finds

| Rule | Level | What it means |
|---|---|---|
| `known-malware` | critical | OSV.dev has a `MAL-` advisory for this package and version. |
| `removed-as-malware` | critical | npm replaced the package with a "security holding" placeholder, which it does after removing malware. |
| `compromise-notice` | critical | The registry's deprecation (npm) or yank (PyPI) note says the version was compromised or malicious. |
| `not-found` | high | No package by this name on the registry: possibly made up. |
| `bad-name` | high | The name breaks the registry's rules or uses lookalike characters (Cyrillic `о` for `o`). Not looked up. |
| `lookalike-name` | high | One or two letters from a popular name, lookalike characters, changed `- _ .` separators, or a popular scoped name under a different scope. Medium if the package is over a year old. Shows the name you probably meant. Known genuine packages with such a name (picomatch, recharts) are not flagged. |
| `too-new` | high | This version was published less than 2 days ago (`--min-age`). |
| `critical-hole` | medium | OSV.dev rates a known security hole in this version critical (not malware). Shows the version that closes it when OSV gives one. Low when another package brings it in. |
| `version-not-found` | medium | The package exists, this version doesn't (removed or never published). |
| `install-script` | medium | The npm version runs `preinstall`, `install` or `postinstall`. Low when at least half of the ten releases before it do too (esbuild, sharp); the text says so when no earlier release did. |
| `deprecated` | low | Deprecated (npm) or yanked (PyPI). |
| `other-advisories` | low | OSV.dev has other advisories that aren't malware. Use `npm audit` or `pip-audit` for those. |

A package with no findings is counted as **nothing found**. That means none of these signs turned up, not that the
package is harmless. A package Package Guard couldn't look up is **not checked**, with the reason; it is never
counted as nothing found.

## Run it

Node 22 or later, on Mac, Windows or Linux. No dependencies.

```
npx @priberry/pkgguard check [folder]
```

It reads `package.json`, `package-lock.json` (or `npm-shrinkwrap.json`), `pnpm-lock.yaml`, `yarn.lock` (v1 and
Berry), `bun.lock`, `requirements.txt` (with `-r` includes inside the folder), `poetry.lock` and `uv.lock`.

Example (real registries, 22 Dec 2026, shortened):

```
CRITICAL npm crossenv
         Removed by npm and replaced with a security placeholder [removed-as-malware]
         npm replaced this package with a "security holding" placeholder, which it does when it removes a malicious
         package. The name is "cross-env" with its - _ . separators changed.
         Instead: cross-env

HIGH     PyPI reqeusts
         Not on the registry (possibly a made-up name) [not-found]
         There is no package by this name on PyPI. ... The name is one letter away from "requests".
         Instead: requests

LOW      npm esbuild@0.24.2
         Runs a script when installed [install-script]

7 packages looked at. Findings: 1 critical, 2 high, 4 low. Nothing found: 1. Not checked: 0.
```

Options: `--json`, `--sarif` (SARIF 2.1.0, for code scanning), `--offline`, `--min-age <days>`,
`--fail-on critical|high|medium|low|none` (default high), `--cache-dir <dir>`, `--now <ISO time>`.

Exit codes: 0 nothing at `--fail-on` or above; 1 findings at that level; 2 usage error; 3 nothing at that level,
but some registry packages couldn't be looked up (offline with no cache, network error), or the folder has no package files. `--allow-unchecked` turns
3 into 0.

### Before an install: `pkgguard wrap`

```
pkgguard wrap npm -- install some-package
pkgguard wrap pip -- install -r requirements.txt
```

`wrap` reads the packages the command names (or, for a bare `npm install`, `npm ci`, `yarn`, `pnpm install` or
`uv sync`, the project's lockfiles), checks them, and then either refuses with the reasons, or runs the real tool
with exactly the same arguments and returns its exit code. Supported: `npm`, `pnpm`, `yarn`, `pip`, `pip3`, `uv`.

- It refuses when a finding is at `--fail-on` or above, or when a registry package couldn't be checked (offline with
  no cache, network error). `--allow-unchecked` runs anyway in the second case.
- Packages from git, a path, an address or another registry (`--registry`, `--index-url`) are listed as not checked
  and their names are not sent anywhere. They don't block.
- Commands that install nothing (`npm run build`, `pip list`) run unchanged without a check.
- `--dry-run` checks and prints the decision without running anything (exit 0 = would run, 1 = would refuse).

`pkgguard setup` prints shell aliases (bash, zsh, fish, PowerShell) for you to add yourself. Package Guard never
edits your shell files, `.npmrc` or `pip.conf`.

### For coding agents

- `pkgguard check --json` or `--sarif` for machine-readable results.
- `pkgguard hook`, for Claude Code: checks each install command before it runs and blocks the ones Package Guard would
  refuse. One setting to add, the same on Mac, Windows and Linux: [docs/claude-code-hook.md](docs/claude-code-hook.md).

## Where the data comes from

- **Malware:** the OSV.dev batch query, `POST https://api.osv.dev/v1/querybatch`
  ([API docs](https://google.github.io/osv.dev/post-v1-querybatch/)). OSV collects the OpenSSF Malicious Packages
  reports as `MAL-` advisories. Queries name the exact version. A package gone from the registry is queried by name.
- **npm:** `GET https://registry.npmjs.org/<name>`
  ([registry API](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md),
  [document formats](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md)). First the
  abbreviated document, which has each version's install-script flag and deprecation note and the time the package
  last changed, but no publish times. The full document is read only when a publish time matters (the package changed
  within `--min-age` days), for lookalike names (to see how old the package is), and when the latest version looks
  like npm's security placeholder. Full documents over 64 MB fall back to the one version's document, and the age
  check is then reported as not done.
- **PyPI:** `GET https://pypi.org/pypi/<name>/json` ([JSON API](https://docs.pypi.org/api/json/)). The first upload
  time of a release is its publish time; a release counts as yanked when all its files are.
- **Popular names** for the lookalike check, in `src/data/`: npm, 504 names picked by hand and kept only if npm's
  [downloads API](https://github.com/npm/registry/blob/main/docs/download-counts.md) counted at least 1,000,000
  downloads in the month to 22 Dec 2026; PyPI, the top 500 from
  [top-pypi-packages](https://hugovk.dev/top-pypi-packages/) (PyPI's public download data, file of 1 Dec 2026).
  Neither list is complete: a lookalike of a name that isn't on the list isn't found.
- **Genuine names** near a popular one, also in `src/data/`, are never called lookalikes: npm packages over a year old
  with at least 100,000 downloads a month (not the ones that mostly catch typos, such as `browserlist`), and projects among PyPI's 15,000 most downloaded. `scripts/genuine-names.mjs`
  rebuilds both lists. The malware, age and script checks still run on them.
- **Lovable's copy of npm.** Lockfiles made by Lovable point at its own cache of npm. Those packages are looked up on npm
  by name and version; the copy itself isn't compared with npm's. Any other registry is left alone, and its package
  names are not sent anywhere.

## Network, cache and determinism

- Only `api.osv.dev`, `registry.npmjs.org` and `pypi.org`, over https. Only GET (the registries, and `/v1/vulns/<id>` on OSV for how serious a hole is), plus the one OSV POST. All of it
  goes through `src/net.mjs`, which checks each address and each redirect against that list, stops after a time
  limit and a size cap, and is tested. See [THREAT-MODEL.md](THREAT-MODEL.md).
- Results are cached in your user cache folder (`~/Library/Caches/pkgguard`, `%LOCALAPPDATA%\pkgguard\Cache`, or
  `$XDG_CACHE_HOME/pkgguard`): registry data for 6 hours (10 minutes for "not found", and for packages with no pinned
  version, since the newest release is what gets installed), OSV.dev results for 1 hour. A cached package that
  doesn't have the version being checked is fetched again. `--offline` uses the cache at any age
  and sends nothing.
- Speed: the first check of a 160-package Next.js lockfile took 55 to 100 seconds on our test Mac (22 Dec 2026),
  mostly downloading registry documents (some, like `next`, are 25 MB unpacked). A second run took under a second.
- Same files, same cache and the same `--now`: the same output, byte for byte.

## Limits (0.3.0)

- The first check of a large project is slow (see above). `wrap npm ci` on a cold cache waits for it.
- If the full npm document can't be fetched when the age check needs it, that package is "not checked" (and `wrap`
  refuses unless `--allow-unchecked`). If a document is over the size cap, the age check is skipped and said so.
- Version ranges in `package.json` (no lockfile) and loose Python requirements are resolved the way npm and pip
  would, roughly. The resolved version and how it was picked are shown.
- Only the packages listed in the files or the command are checked. For a fresh `npm install x`, x's own
  dependencies are checked only once they are in your lockfile.
- `npx`, `bunx`, `pipx`, `uv run --with` and `bun add` are not wrapped. `pyproject.toml` alone is not read.
- Names from a private registry set in `.npmrc` or `pip.conf` (not on the command line) are still looked up on the
  public registries. Use a lockfile with `resolved` addresses, or don't run Package Guard on private packages.
- Windows: the PATH lookup and `cmd.exe` quoting for `.cmd` shims are unit-tested, but have not been run on a real
  Windows machine yet.

## Tests

```
node scripts/test.mjs
```

Runs every test with a throwaway HOME, cache and git config, against fake npm, PyPI and OSV servers on 127.0.0.1.
The real hosts are never contacted in tests.

## License

Apache-2.0.
