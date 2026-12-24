# Changelog

## 0.1.1 (not released yet)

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
