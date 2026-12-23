// Package names and registry text. Names are checked against each registry's own rules before they go into any
// address; text from a registry (deprecation and yank messages) is untrusted and is cleaned before it is shown.

// npm: https://github.com/npm/validate-npm-package-name. Old packages may have capital letters, so they are allowed.
const NPM_NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
// PyPI: https://packaging.python.org/en/latest/specifications/name-normalization/
const PYPI_NAME = /^(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$/;

export function hasNonAscii(s) {
  return /[^\x20-\x7e]/.test(s);
}

export function validNpmName(name) {
  return typeof name === "string" && name.length > 0 && name.length <= 214 && NPM_NAME.test(name) && !name.includes("..") && !/^[._]/.test(name);
}

export function validPypiName(name) {
  return typeof name === "string" && name.length > 0 && name.length <= 200 && PYPI_NAME.test(name);
}

export function validName(ecosystem, name) {
  return ecosystem === "npm" ? validNpmName(name) : validPypiName(name);
}

export function normalizePypi(name) {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

// The name as the registry knows it (PyPI names are compared after normalizing).
export function canonicalName(ecosystem, name) {
  return ecosystem === "PyPI" ? normalizePypi(name) : name;
}

export function npmPath(name) {
  // "@scope/name" -> "@scope%2fname". encodeURIComponent also escapes anything the name rules let through.
  return name.startsWith("@") ? "@" + encodeURIComponent(name.slice(1)) : encodeURIComponent(name);
}

// Control, bidi and zero-width characters are removed; the result is one line, at most `max` characters.
// eslint-disable-next-line no-control-regex
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
export function cleanText(s, max = 160) {
  if (typeof s !== "string") return "";
  const one = s.replace(UNSAFE, " ").replace(/\s+/g, " ").trim();
  return one.length > max ? one.slice(0, max - 1) + "…" : one;
}

// A name shown back to the person: unsafe characters made visible as \u{..}, length capped.
export function showName(s, max = 120) {
  const t = String(s).replace(/[^\x20-\x7e]/g, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
  return t.length > max ? t.slice(0, max - 1) + "…" : t;
}

// Plain code-point order, the same on every machine and locale.
export function cmp(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
