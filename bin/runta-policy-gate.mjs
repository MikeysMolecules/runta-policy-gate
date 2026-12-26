#!/usr/bin/env node
import { scanPath, formatHuman, clean, VERSION, RULES } from "../src/scan.mjs";

// RPG-06: JSON.stringify escapes only U+0000 to U+001F. Escape DEL, C1 controls, line separators, and bidi overrides too.
function escapeJsonOutput(text) {
  return text.replace(/[\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

function usage() {
  return [
    "runta-policy-gate " + VERSION,
    "Usage: runta-policy-gate [path] [--json] [--fail-on error|warning|info] [--list-rules]",
    "",
    "Checks local Runta runtime configs, SDK code, CLI scripts, and MCP configs.",
    "Reads local files only and never contacts a server.",
    "",
    "Exit codes: 0 pass, 1 findings at or above the fail level, 2 usage error, unreadable path, or incomplete scan.",
    "",
  ].join("\n");
}

const args = process.argv.slice(2);
let json = false;
let failOn = "warning";
let target = null;

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--json") json = true;
  else if (arg === "--help" || arg === "-h") {
    process.stdout.write(usage());
    process.exit(0);
  } else if (arg === "--version" || arg === "-v") {
    process.stdout.write(VERSION + "\n");
    process.exit(0);
  } else if (arg === "--list-rules") {
    for (const id of Object.keys(RULES).sort()) {
      const r = RULES[id];
      process.stdout.write(id + "  " + r.severity.padEnd(7) + "  " + r.title + "\n");
    }
    process.exit(0);
  } else if (arg === "--fail-on") {
    const value = args[++i];
    if (!["error", "warning", "info"].includes(value)) {
      process.stderr.write("runta-policy-gate: --fail-on must be error, warning, or info\n");
      process.exit(2);
    }
    failOn = value;
  } else if (arg.startsWith("-") && arg !== "-") {
    process.stderr.write("runta-policy-gate: unknown option " + clean(arg) + "\n");
    process.exit(2);
  } else if (target === null) target = arg;
  else {
    process.stderr.write("runta-policy-gate: only one path is accepted\n");
    process.exit(2);
  }
}

if (target === null) target = ".";

let report;
try {
  report = scanPath(target, { failOn });
} catch (err) {
  process.stderr.write("runta-policy-gate: scan failed: " + (err && err.message ? err.message : String(err)) + "\n");
  process.exit(2);
}
const out = json ? escapeJsonOutput(JSON.stringify(report, null, 2)) + "\n" : formatHuman(report);
process.stdout.write(out, () => process.exit(report.exit_code));
