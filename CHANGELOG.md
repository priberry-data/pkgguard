# Changelog

## 0.3.0

- **New: `pkgguard hook`, the Claude Code hook built in.** One setting to add, the same on Mac, Windows and Linux. It replaces
  the script our guide told you to copy. **On Windows that script blocked every install**, because Node can't start
  `pkgguard` by name there. If you copied it, delete it and use the new setting.
- The hook now also checks commands run through Claude Code's PowerShell tool, Windows paths such as `C:\\tools\\npm.cmd`, and
  `py -m pip`. It checks the folder the command runs in, following a plain `cd folder && npm ci`; before, always the project's.
- `pkgguard setup`: the PowerShell lines lost a `--` on the way. Print them again to get the corrected ones. To pass your own
  `--` in PowerShell, write `'--'`: PowerShell removes a bare one before any function sees it.
- The printed lines now run in the tests in real shells: bash, zsh, fish, Windows PowerShell and PowerShell 7.

## 0.2.0

- **A known critical hole is its own finding.** 0.1.1 showed a Next.js version that lets strangers run code on the server as
  one LOW line about "39 advisories". It is now MEDIUM, `critical-hole`, with what the hole is and the version that closes
  them all.
- It is MEDIUM for a package your project asks for, and LOW for one that another package brings in. By default it refuses no
  install and fails no build: `--fail-on medium` does that.
- We tried it on 50 public AI-built Next.js apps, as they were saved. All 50 had at least one, 49 of them in Next.js itself.
- If OSV.dev can't say how serious an advisory is, the report says so.
- New requests: `GET https://api.osv.dev/v1/vulns/<id>`, one per advisory, kept for a day.

## 0.1.1 (25 December 2026)

We ran 0.1.0 on 76 public apps. 74 of them got several MEDIUM warnings about packages that are fine, and some apps
built on Lovable had most of their packages skipped.

- **Apps built on Lovable are checked.** Their lockfiles name Lovable's own copy of npm, and those packages were left out
  as "from another registry" (430 of 431 in one app). They are now looked up on npm.
- **Genuine packages are no longer called lookalikes.** picomatch, recharts, `@aws-sdk/client-sso` and about 280 others are on a list of real
  names near a popular one. Fakes such as `braceexpansion` are still flagged.
- **Install scripts are judged by the package's own history.** A script the releases before it had too is LOW. One that
  no earlier release had stays MEDIUM and says so.
- **A shorter report.** More than three LOW findings of one kind print as one entry; `--json` and SARIF list each. When
  some packages couldn't be checked, the first line says how many instead of a bare "No findings".

- **`npx @priberry/pkgguard` on its own checks the folder you're in.** It used to print the help. In a folder with no
  package files it still does.

On the same 76 apps, findings at medium or above went from about 600 to 3.

## 0.1.0

First release.
