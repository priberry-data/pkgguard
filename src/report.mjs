// Text, JSON and SARIF output. No timestamps and no machine-specific paths beyond the target as given, so the same
// input, cache and clock give the same bytes.
import { VERSION } from "./version.mjs";
import { RULES } from "./check.mjs";
import { showName, cmp } from "./names.mjs";
import { POPULAR_SOURCES } from "./typosquat.mjs";

export const FOOTER = "Package Guard looks for known warning signs. \"Nothing found\" means none of those signs turned up; it is not a promise that a package is harmless.";

const label = (f) => `${f.ecosystem} ${showName(f.name)}${f.version ? "@" + showName(f.version, 60) : ""}`;

export function toText(result, { title }) {
  const L = [];
  L.push(`Package Guard ${VERSION}: ${title}`);
  if (result.transport) L.push(`  ${result.transport}`);
  if (result.offline) L.push("  Offline: used cached data only.");
  L.push("");
  if (!result.findings.length) L.push(result.packages === 0 ? "Nothing was checked." : "No findings.");
  for (const f of result.findings) {
    L.push(`${f.severity.toUpperCase().padEnd(9)}${label(f)}`);
    L.push(`         ${RULES[f.rule].title} [${f.rule}]`);
    L.push(`         ${f.reason}`);
    if (f.alternative) L.push(`         Instead: ${showName(f.alternative)}`);
    L.push(`         In: ${f.files.map((x) => showName(x)).join(", ")}`);
    L.push("");
  }
  const counts = ["critical", "high", "medium", "low"].map((s) => [s, result.findings.filter((f) => f.severity === s).length]).filter(([, n]) => n);
  L.push(`${result.packages} package${result.packages === 1 ? "" : "s"} looked at. Findings: ${counts.length ? counts.map(([s, n]) => `${n} ${s}`).join(", ") : "none"}. Nothing found: ${result.nothingFound}. Not checked: ${result.notChecked.length}.`);
  if (result.notChecked.length) {
    L.push("");
    L.push("Not checked:");
    for (const n of result.notChecked.slice(0, 50)) L.push(`  ${n.ecosystem} ${showName(n.name)}${n.version ? "@" + showName(n.version, 60) : n.spec ? " " + showName(n.spec, 60) : ""}: ${n.reason} (${n.files.map((x) => showName(x)).join(", ")})`);
    if (result.notChecked.length > 50) L.push(`  …and ${result.notChecked.length - 50} more (use --json for all).`);
  }
  for (const n of result.notes || []) L.push(`Note: ${showName(n.file)}: ${n.reason}`);
  L.push("");
  L.push(FOOTER);
  return L.join("\n") + "\n";
}

export function toJson(result, meta) {
  return JSON.stringify({
    tool: "pkgguard",
    version: VERSION,
    schemaVersion: 1,
    ...meta,
    transport: result.transport || null,
    packages: result.packages,
    nothingFound: result.nothingFound,
    findings: result.findings,
    notChecked: result.notChecked,
    notes: result.notes || [],
    note: FOOTER,
  }, null, 2) + "\n";
}

const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };

// SARIF 2.1.0, https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
export function toSarif(result) {
  const rules = Object.entries(RULES).sort(([a], [b]) => cmp(a, b)).map(([id, r]) => ({
    id,
    name: id.replace(/(^|-)([a-z])/g, (_, __, c) => c.toUpperCase()),
    shortDescription: { text: r.title },
    defaultConfiguration: { level: LEVEL[r.severity] },
    properties: { severity: r.severity },
  }));
  const results = result.findings.map((f) => ({
    ruleId: f.rule,
    level: LEVEL[f.severity],
    message: { text: `${label(f)}: ${f.reason}${f.alternative ? ` Instead: ${f.alternative}.` : ""}` },
    locations: f.files.filter((x) => x !== "(command)").map((x) => ({ physicalLocation: { artifactLocation: { uri: x, uriBaseId: "%SRCROOT%" } } })),
    partialFingerprints: { "pkgguard/v1": `${f.rule}:${f.ecosystem}:${f.name}:${f.version ?? ""}` },
    properties: { severity: f.severity, ecosystem: f.ecosystem, package: f.name, version: f.version, ...(f.alternative ? { alternative: f.alternative } : {}) },
  }));
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Package Guard", semanticVersion: VERSION, informationUri: "https://priberry.com", rules } },
      results,
      properties: { notChecked: result.notChecked.length, nothingFound: result.nothingFound, popularLists: POPULAR_SOURCES },
    }],
  }, null, 2) + "\n";
}
