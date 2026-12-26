# runta-policy-gate

An AI agent running in a Runta runtime can quietly reach any outside server, carry a real key in its settings, or lose its saved work, because a few defaults and small config mistakes are easy to miss. You or your AI coding bot can run this checker on a local project folder, and it lists those mistakes with the file and line, without contacting Runta or any other server.

## Give This to Your AI Coding Bot

```
Run runta-policy-gate on this project folder. Read the report. Do not change files unless I ask. Tell me each finding, where it is, why it matters, and whether it is an error, a warning, or a note.
```

## What it checks

This is a small MIT command line tool and library with no package dependencies. It reads local files only. It understands JSON, JSON with comments, a practical subset of YAML, a subset of TOML, Python, JavaScript, TypeScript, shell scripts, and fenced code blocks in docs.

Egress allowlists:

* A runtime that is created with no allowlist, or a policy left in denylist mode. Runta starts a new runtime with a denylist that has no denied hosts, which its docs call the default open policy.
* Allowlist entries that match every host, such as `*`, `0.0.0.0/0`, or a whole top level domain wildcard.
* Allowlist entries written as URLs, including plain `http://` entries.
* Cloud metadata addresses such as `169.254.169.254` in an allowlist or a raw TCP allowlist.
* Raw TCP allowlist entries that are not an exact host and port, and TLS passthrough entries that match every host.
* An evaluation contract that sets `install_egress` to `*`.

Secret handling:

* Hardcoded Runta tokens, model provider keys, GitHub tokens, and similar credentials. The value is never printed.
* A literal secret value passed to `secrets.set`, or passed on the command line with `--value` or `--token`.
* A Runta token stored in `config.toml` or an env file, or printed by a log statement.
* Secrets placed in runtime environment variables, which Runta documents as non secret.
* Secret stubs with no path, which the CLI applies to all paths, wildcard stub hosts, plain HTTP stub targets, and query string injection.

Checkpoints, durability, and MCP:

* A project that creates runtimes but never creates a checkpoint.
* Runtime images set to `latest`, and Runta packages declared without an exact version.
* Retry settings outside the 1 to 16 range the Python SDK accepts, and retry loops with no attempt limit.
* Runtime commands with no timeout, reported as notes.
* Runta MCP entries that use plain HTTP, point somewhere other than the documented server URL, store a bearer token, use a transport other than Streamable HTTP, or request the `runtime:manage` scope.
* A Runta API endpoint or a published port that uses plain HTTP.

## Run it

```
node bin/runta-policy-gate.mjs /path/to/project
node bin/runta-policy-gate.mjs /path/to/project --json
node bin/runta-policy-gate.mjs /path/to/project --fail-on info
node bin/runta-policy-gate.mjs --list-rules
```

Exit code 0 means no finding at the chosen level and every file was read. Exit code 1 means findings. Exit code 2 means the path or the options could not be used, or the scan was incomplete. A scan is incomplete when a folder or file could not be read, when a folder is deeper than the depth limit, when the file count limit is reached, or when a file that would be checked is skipped because it is larger than 2 MB or contains a NUL byte. An incomplete scan prints `complete: false` and exits with code 2 unless a finding fails the run. By default, errors and warnings fail the run and notes do not. The report prints elapsed runtime in milliseconds.

## Safety guards

The checker does not follow symlinks, skips files larger than 2000000 bytes, skips binary files, stops at a directory depth of 40, refuses config nesting deeper than 200 levels, and never prints secret values.

## Use as a library

```
import { scanPath, formatHuman } from "runta-policy-gate";

const report = scanPath("./project", { failOn: "warning" });
console.log(formatHuman(report));
```

## Limits

The checker reads text and reports patterns. It does not run your code, does not call the Runta API, and cannot see policies that exist only on the Runta side. YAML support covers mappings, lists, and scalars, and keeps anchors as plain text.

## License

MIT. See LICENSE.
