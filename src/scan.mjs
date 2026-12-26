import fs from "node:fs";
import path from "node:path";

export const VERSION = "0.1.0";

const MAX_FILE_BYTES = 2_000_000;
const MAX_FILES = 20000;
const MAX_DEPTH = 40;
const MAX_NESTING = 200;
const MAX_FINDINGS = 5000;
const SKIP_DIRS = new Set([".git", "node_modules", "_work", ".venv", "venv", "__pycache__", ".hg", ".svn"]);

const CODE_EXT = new Set([".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", ".mts", ".cts"]);
const SHELL_EXT = new Set([".sh", ".bash", ".zsh"]);
const JSON_EXT = new Set([".json", ".jsonc"]);
const YAML_EXT = new Set([".yaml", ".yml"]);
const TOML_EXT = new Set([".toml"]);
const DOC_EXT = new Set([".md", ".mdx", ".txt", ".rst"]);
const SPECIAL_NAMES = new Set(["dockerfile", "makefile", ".env", ".mcp.json", "mcp.json", "containerfile"]);

export const RULES = {
  RPG001: { severity: "warning", title: "No egress allowlist", source: "https://runta.com/docs/getting-started/governance-and-audit/" },
  RPG002: { severity: "error", title: "Egress allowlist is open to every host", source: "https://runta.com/docs/evaluations/agent-contract/" },
  RPG003: { severity: "warning", title: "Egress entry is a URL, not a host", source: "https://runta.com/docs/runtime/egress/" },
  RPG004: { severity: "error", title: "Cloud metadata address allowed", source: "https://runta.com/openapi.yaml" },
  RPG005: { severity: "warning", title: "Denylist leaves the default open egress", source: "https://runta.com/docs/runtime/egress/" },
  RPG006: { severity: "warning", title: "Raw TCP allowlist entry is broad or malformed", source: "https://runta.com/openapi.yaml" },
  RPG007: { severity: "warning", title: "TLS passthrough host is broad", source: "https://runta.com/openapi.yaml" },
  RPG010: { severity: "error", title: "Hardcoded credential", source: "https://runta.com/docs/getting-started/cli-and-sdk-token/" },
  RPG011: { severity: "error", title: "Secret value written literally", source: "https://runta.com/docs/runtime/secrets-and-secret-injection/" },
  RPG012: { severity: "warning", title: "Secret placed in runtime environment variables", source: "https://runta.com/openapi.yaml" },
  RPG013: { severity: "warning", title: "Secret stub is not scoped to a path", source: "https://runta.com/docs/reference/cli/secrets/" },
  RPG014: { severity: "error", title: "Secret stub sends the credential over plain HTTP", source: "https://runta.com/docs/runtime/secrets-and-secret-injection/" },
  RPG015: { severity: "warning", title: "Secret stub host is broad", source: "https://runta.com/docs/reference/cli/secrets/" },
  RPG016: { severity: "warning", title: "Credential may be printed or logged", source: "https://runta.com/docs/getting-started/cli-and-sdk-token/" },
  RPG017: { severity: "warning", title: "Credential passed on a command line", source: "https://runta.com/docs/runtime/secrets-and-secret-injection/" },
  RPG018: { severity: "warning", title: "Secret stub injects into the query string", source: "https://runta.com/openapi.yaml" },
  RPG020: { severity: "info", title: "No checkpoint in a project that creates runtimes", source: "https://runta.com/docs/runtime/checkpoints/" },
  RPG021: { severity: "warning", title: "Runtime image is not pinned", source: "https://runta.com/openapi.yaml" },
  RPG022: { severity: "warning", title: "Retry setting outside the SDK limit", source: "https://pypi.org/project/runta-sdk/" },
  RPG023: { severity: "info", title: "Command runs without a timeout", source: "https://runta.com/docs/reference/agent-skills/runta-python-sdk/" },
  RPG024: { severity: "warning", title: "Automatic retry loop has no attempt limit", source: "https://pypi.org/project/runta-sdk/" },
  RPG025: { severity: "warning", title: "Runta package version is not pinned", source: "https://www.npmjs.com/package/@runta/runta-sdk" },
  RPG030: { severity: "error", title: "Runta MCP server URL is not HTTPS", source: "https://runta.com/docs/integrations/mcp/" },
  RPG031: { severity: "error", title: "Runta MCP config stores a bearer token", source: "https://runta.com/docs/integrations/mcp/" },
  RPG032: { severity: "warning", title: "Runta MCP URL does not match the documented endpoint", source: "https://runta.com/docs/integrations/mcp/" },
  RPG033: { severity: "info", title: "Runta MCP config grants runtime manage scope", source: "https://runta.com/docs/integrations/mcp/" },
  RPG034: { severity: "warning", title: "Runta MCP transport is not Streamable HTTP", source: "https://runta.com/docs/integrations/mcp/" },
  RPG040: { severity: "error", title: "Runta API endpoint uses plain HTTP", source: "https://runta.com/docs/reference/sdk/" },
  RPG041: { severity: "warning", title: "Published port uses plain HTTP ingress", source: "https://runta.com/docs/runtime/publish-a-service/" },
  RPG090: { severity: "warning", title: "Config file could not be parsed", source: "local" },
  RPG091: { severity: "info", title: "Path skipped by a safety guard", source: "local" },
};

const SEV_RANK = { info: 1, warning: 2, error: 3 };

function nowMs() {
  return Number(process.hrtime.bigint() / 1000000n);
}

function isInside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === "" || ((rel !== ".." && !rel.startsWith(".." + path.sep)) && !path.isAbsolute(rel));
}

function relOf(root, full) {
  const rel = path.relative(root, full);
  return rel === "" ? "." : rel.split(path.sep).join("/");
}

function looksBinary(buf) {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

function lineOf(starts, index) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

class Collector {
  constructor() {
    this.findings = [];
    this.seen = new Set();
    this.truncated = false;
    this.overflow = { error: 0, warning: 0, info: 0 };
  }
  add(id, file, line, message, severityOverride) {
    const rule = Object.hasOwn(RULES, id) ? RULES[id] : null;
    if (!rule) return;
    const severity = severityOverride || rule.severity;
    const key = id + "|" + file + "|" + line + "|" + message;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    if (this.findings.length >= MAX_FINDINGS) {
      this.truncated = true;
      if (Object.hasOwn(this.overflow, severity)) this.overflow[severity]++;
      return;
    }
    this.findings.push({ id, severity, title: rule.title, path: file, line, message, source: rule.source });
  }
}

function walk(rootReal, skipped) {
  const files = [];
  const seenDirs = new Set([rootReal]);
  const stack = [{ dir: rootReal, depth: 0 }];
  while (stack.length) {
    const { dir, depth } = stack.pop();
    if (depth > MAX_DEPTH) {
      skipped.push({ path: relOf(rootReal, dir), reason: "directory depth over " + MAX_DEPTH });
      continue;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      skipped.push({ path: relOf(rootReal, dir), reason: "unreadable directory" });
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      if (files.length >= MAX_FILES) {
        skipped.push({ path: relOf(rootReal, dir), reason: "file count limit " + MAX_FILES });
        return files;
      }
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        skipped.push({ path: relOf(rootReal, full), reason: "unreadable" });
        continue;
      }
      if (st.isSymbolicLink()) {
        let targetReal = null;
        let why = "symlink not followed";
        try {
          targetReal = fs.realpathSync(full);
        } catch (err) {
          why = err && err.code === "ENOENT" ? "broken symlink not followed" : "symlink loop or unreadable symlink not followed";
        }
        if (targetReal && !isInside(rootReal, targetReal)) why = "symlink leaves the scan root, not followed";
        skipped.push({ path: relOf(rootReal, full), reason: why });
        continue;
      }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        let real;
        try {
          real = fs.realpathSync(full);
        } catch {
          skipped.push({ path: relOf(rootReal, full), reason: "unreadable directory" });
          continue;
        }
        if (!isInside(rootReal, real)) {
          skipped.push({ path: relOf(rootReal, full), reason: "directory leaves the scan root" });
          continue;
        }
        if (seenDirs.has(real)) {
          skipped.push({ path: relOf(rootReal, full), reason: "directory already visited" });
          continue;
        }
        seenDirs.add(real);
        stack.push({ dir: real, depth: depth + 1 });
        continue;
      }
      if (!st.isFile()) {
        skipped.push({ path: relOf(rootReal, full), reason: "not a regular file" });
        continue;
      }
      files.push({ full, rel: relOf(rootReal, full), size: st.size });
    }
  }
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return files;
}

function readRoot(target, skipped) {
  let st;
  try {
    st = fs.lstatSync(target);
  } catch {
    return { error: "path does not exist or cannot be read" };
  }
  let real;
  try {
    real = fs.realpathSync(target);
  } catch {
    return { error: "path is a broken symlink or a symlink loop" };
  }
  let rst;
  try {
    rst = fs.statSync(real);
  } catch {
    return { error: "path cannot be read" };
  }
  if (rst.isDirectory()) {
    try {
      fs.accessSync(real, fs.constants.R_OK | fs.constants.X_OK);
      fs.readdirSync(real);
    } catch {
      return { error: "scan root directory cannot be read" };
    }
    return { kind: "dir", rootReal: real, files: walk(real, skipped) };
  }
  if (rst.isFile()) {
    try {
      fs.accessSync(real, fs.constants.R_OK);
    } catch {
      return { error: "scan root file cannot be read" };
    }
    const parent = path.dirname(real);
    return { kind: "file", rootReal: parent, files: [{ full: real, rel: path.basename(real), size: rst.size }] };
  }
  void st;
  return { error: "path is not a regular file or directory" };
}

function readText(file, skipped) {
  if (file.size > MAX_FILE_BYTES) {
    skipped.push({ path: file.rel, reason: "file larger than " + MAX_FILE_BYTES + " bytes" });
    return null;
  }
  let fd;
  try {
    fd = fs.openSync(file.full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      skipped.push({ path: file.rel, reason: "not a regular file" });
      return null;
    }
    const buf = Buffer.alloc(Math.min(st.size, MAX_FILE_BYTES + 1));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    const data = buf.subarray(0, n);
    if (data.length > MAX_FILE_BYTES) {
      skipped.push({ path: file.rel, reason: "file larger than " + MAX_FILE_BYTES + " bytes" });
      return null;
    }
    if (looksBinary(data)) {
      skipped.push({ path: file.rel, reason: "binary file" });
      return null;
    }
    let text = data.toString("utf8");
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return text;
  } catch {
    skipped.push({ path: file.rel, reason: "unreadable" });
    return null;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function classify(rel) {
  const base = path.posix.basename(rel).toLowerCase();
  const ext = path.posix.extname(base);
  if (base === "package.json" || base === "package-lock.json") return "manifest";
  if (/^requirements.*\.txt$/.test(base) || /^constraints.*\.txt$/.test(base)) return "manifest";
  if (SPECIAL_NAMES.has(base) || base.startsWith(".env.") || base.startsWith("dockerfile")) return base.includes("mcp") ? "json" : "text";
  if (JSON_EXT.has(ext)) return base.includes("mcp") ? "json" : "json";
  if (YAML_EXT.has(ext)) return "yaml";
  if (TOML_EXT.has(ext)) return "toml";
  if (CODE_EXT.has(ext)) return "code";
  if (SHELL_EXT.has(ext)) return "shell";
  if (DOC_EXT.has(ext)) return "doc";
  if (base === "requirements.txt" || base.startsWith("requirements")) return "manifest";
  if (ext === "") return "text";
  return null;
}

// ---------- JSON / JSONC ----------

export function stripJsonc(text) {
  const out = text.split("");
  let i = 0;
  let inStr = false;
  while (i < text.length) {
    const c = text[i];
    if (inStr) {
      if (c === "\\") { i += 2; continue; }
      if (c === '"') inStr = false;
      i++;
      continue;
    }
    if (c === '"') { inStr = true; i++; continue; }
    if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") { out[i] = " "; i++; }
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      out[i] = " "; out[i + 1] = " ";
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        if (text[i] !== "\n") out[i] = " ";
        i++;
      }
      if (i < text.length) { out[i] = " "; out[i + 1] = " "; i += 2; }
      continue;
    }
    i++;
  }
  // trailing commas
  inStr = false;
  for (let j = 0; j < out.length; j++) {
    const c = out[j];
    if (inStr) {
      if (c === "\\") { j++; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; continue; }
    if (c === ",") {
      let k = j + 1;
      while (k < out.length && (out[k] === " " || out[k] === "\n" || out[k] === "\r" || out[k] === "\t")) k++;
      if (out[k] === "}" || out[k] === "]") out[j] = " ";
    }
  }
  return out.join("");
}

function nestingTooDeep(text) {
  let depth = 0;
  let inStr = false;
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (c === "\\") { i++; continue; }
      if (c === quote) inStr = false;
      continue;
    }
    if (c === '"' || c === "'") { inStr = true; quote = c; continue; }
    if (c === "{" || c === "[") {
      depth++;
      if (depth > MAX_NESTING) return true;
    } else if (c === "}" || c === "]") {
      depth--;
    }
  }
  return false;
}

function parseJson(text) {
  if (nestingTooDeep(text)) return { ok: false, reason: "nesting deeper than " + MAX_NESTING };
  let value;
  let src = text;
  try {
    value = JSON.parse(text);
  } catch {
    try {
      src = stripJsonc(text);
      value = JSON.parse(src);
    } catch {
      return { ok: false, reason: "invalid JSON" };
    }
  }
  try {
    attachJsonLines(value, src);
  } catch {
    /* line numbers fall back to 1 */
  }
  return { ok: true, value };
}

// Walks JSON text in parallel with the parsed value and records the line of each container.
function attachJsonLines(value, src) {
  if (value === null || typeof value !== "object") return;
  const starts = lineIndex(src);
  let i = 0;
  const ws = () => { while (i < src.length && /\s/.test(src[i])) i++; };
  const str = () => { i++; while (i < src.length) { if (src[i] === "\\") { i += 2; continue; } if (src[i] === '"') { i++; return; } i++; } };
  const mark = (v, line) => {
    if (v && typeof v === "object") {
      try { Object.defineProperty(v, "line", { value: line, enumerable: false, configurable: true }); } catch { /* ignore */ }
    }
  };
  const val = (v) => {
    ws();
    const c = src[i];
    if (c === "{") {
      mark(v, lineOf(starts, i));
      i++;
      ws();
      if (src[i] === "}") { i++; return; }
      while (i < src.length) {
        ws();
        if (src[i] !== '"') return;
        const kstart = i;
        str();
        let key;
        try { key = JSON.parse(src.slice(kstart, i)); } catch { key = null; }
        ws();
        if (src[i] === ":") i++;
        ws();
        const childLine = lineOf(starts, i);
        const child = v && typeof v === "object" && key !== null ? v[key] : undefined;
        if (typeof child === "string" && v && typeof v === "object") {
          if (!Object.prototype.hasOwnProperty.call(v, "__lines")) Object.defineProperty(v, "__lines", { value: {}, enumerable: false, configurable: true });
          v.__lines[key] = childLine;
        }
        val(child);
        ws();
        if (src[i] === ",") { i++; continue; }
        if (src[i] === "}") { i++; return; }
        return;
      }
      return;
    }
    if (c === "[") {
      i++;
      ws();
      if (src[i] === "]") { i++; return; }
      let idx = 0;
      while (i < src.length) {
        ws();
        const itemLine = lineOf(starts, i);
        let item = Array.isArray(v) ? v[idx] : undefined;
        if (Array.isArray(v) && item !== undefined && (item === null || typeof item !== "object")) {
          item = { value: item === null ? "" : String(item), line: itemLine };
          if (item.value === "" && v[idx] === null) item.wasNull = true;
          v[idx] = item;
        }
        mark(item, itemLine);
        val(item);
        idx++;
        ws();
        if (src[i] === ",") { i++; continue; }
        if (src[i] === "]") { i++; return; }
        return;
      }
      return;
    }
    if (c === '"') { str(); return; }
    while (i < src.length && !/[\s,\]}]/.test(src[i])) i++;
  };
  val(value);
}

function keyLine(obj, names, fallback) {
  if (obj && typeof obj === "object" && obj.__lines) {
    for (const n of names) if (obj.__lines[n]) return obj.__lines[n];
  }
  return fallback;
}

// ---------- YAML subset (mappings, lists, scalars; anchors kept as plain text) ----------

function stripYamlComment(line) {
  let inS = false;
  let inD = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (c === "#" && !inS && !inD && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) return line.slice(0, i);
  }
  return line;
}

function yamlScalar(raw) {
  let s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"') && s.length >= 2) || (s.startsWith("'") && s.endsWith("'") && s.length >= 2)) s = s.slice(1, -1);
  return s;
}

function splitFlow(inner) {
  const parts = [];
  let cur = "";
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    if (!inS && !inD) {
      if (c === "[" || c === "{") depth++;
      if (c === "]" || c === "}") depth--;
      if (c === "," && depth === 0) { parts.push(cur); cur = ""; continue; }
    }
    cur += c;
  }
  if (cur.trim() !== "") parts.push(cur);
  return parts;
}

function flowValue(raw, line) {
  const s = raw.trim();
  if (s.startsWith("[") && s.endsWith("]")) {
    return splitFlow(s.slice(1, -1)).map((p) => ({ value: yamlScalar(p), line }));
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const obj = {};
    for (const p of splitFlow(s.slice(1, -1))) {
      const idx = p.indexOf(":");
      if (idx < 0) continue;
      obj[yamlScalar(p.slice(0, idx))] = { value: yamlScalar(p.slice(idx + 1)), line };
    }
    return obj;
  }
  return yamlScalar(s);
}

export function parseYamlDocs(text) {
  const lines = text.split("\n");
  const docs = [];
  let root = {};
  // stack entries: {indent, container, kind}
  let stack = [{ indent: -1, container: root, kind: "map" }];
  let pendingKey = null; // {container, key, indent}
  let blockSkipIndent = -1;
  for (let n = 0; n < lines.length; n++) {
    const rawLine = lines[n].replace(/\r$/, "");
    if (/^\s*$/.test(rawLine)) continue;
    const indent = rawLine.length - rawLine.replace(/^[ ]*/, "").length;
    if (blockSkipIndent >= 0) {
      if (indent > blockSkipIndent) continue;
      blockSkipIndent = -1;
    }
    const trimmed = rawLine.trim();
    if (trimmed === "---" || trimmed === "...") {
      if (trimmed === "---") {
        docs.push(root);
        root = {};
        stack = [{ indent: -1, container: root, kind: "map" }];
        pendingKey = null;
      }
      continue;
    }
    if (trimmed.startsWith("%")) continue;
    const line = stripYamlComment(rawLine);
    const content = line.trim();
    if (content === "") continue;

    if (content === "-" || content.startsWith("- ")) {
      while (stack.length > 1 && indent < stack[stack.length - 1].indent) stack.pop();
      let top = stack[stack.length - 1];
      if (pendingKey && indent >= pendingKey.indent && !(top.kind === "list" && top.indent === indent)) {
        const list = [];
        pendingKey.container[pendingKey.key] = list;
        stack.push({ indent, container: list, kind: "list" });
        top = stack[stack.length - 1];
        pendingKey = null;
      }
      if (top.kind !== "list") {
        // list at root or unexpected; create root list
        if (stack.length === 1 && !Array.isArray(root)) {
          if (Object.keys(root).length === 0) {
            root = [];
            stack = [{ indent, container: root, kind: "list" }];
            top = stack[0];
          }
        }
      }
      if (top.kind !== "list") continue;
      const rest = content === "-" ? "" : content.slice(2).trim();
      const itemIndent = indent + 2;
      if (rest === "") {
        const child = { line: n + 1 };
        top.container.push(child);
        pendingKey = null;
        stack.push({ indent: itemIndent, container: child, kind: "map", placeholder: true });
        continue;
      }
      const kv = matchKey(rest);
      if (kv) {
        const obj = { line: n + 1 };
        top.container.push(obj);
        const entry = { indent: itemIndent, container: obj, kind: "map" };
        stack.push(entry);
        applyKey(obj, kv, itemIndent, n + 1, (pk) => { pendingKey = pk; }, (bi) => { blockSkipIndent = bi; });
      } else {
        top.container.push({ value: flowValue(rest, n + 1), line: n + 1 });
      }
      continue;
    }

    const kv = matchKey(content);
    if (!kv) continue;
    // close lists/maps deeper than this indent
    while (stack.length > 1 && indent < stack[stack.length - 1].indent) stack.pop();
    let top = stack[stack.length - 1];
    if (top.placeholder && Array.isArray(top.container) === false) {
      top.placeholder = false;
    }
    if (top.kind === "list") {
      // mapping item continuation not using dash (rare); skip
      continue;
    }
    if (pendingKey && indent > pendingKey.indent) {
      const child = {};
      pendingKey.container[pendingKey.key] = child;
      stack.push({ indent, container: child, kind: "map" });
      top = stack[stack.length - 1];
    }
    pendingKey = null;
    applyKey(top.container, kv, indent, n + 1, (pk) => { pendingKey = pk; }, (bi) => { blockSkipIndent = bi; });
  }
  docs.push(root);
  return docs;
}

function matchKey(content) {
  // key: value   or   key:
  let inS = false;
  let inD = false;
  for (let i = 0; i < content.length; i++) {
    const c = content[i];
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (c === ":" && !inS && !inD && (i + 1 === content.length || content[i + 1] === " ")) {
      const key = yamlScalar(content.slice(0, i));
      if (!key) return null;
      return { key, value: content.slice(i + 1).trim() };
    }
  }
  return null;
}

function applyKey(container, kv, indent, lineNo, setPending, setBlock) {
  if (Array.isArray(container)) return;
  if (kv.value === "") {
    setPending({ container, key: kv.key, indent });
    container[kv.key] = { value: "", line: lineNo };
    return;
  }
  if (kv.value === "|" || kv.value === ">" || kv.value === "|-" || kv.value === ">-" || kv.value === "|+" || kv.value === ">+") {
    setBlock(indent);
    container[kv.key] = { value: "", line: lineNo };
    return;
  }
  container[kv.key] = typeof flowValue(kv.value, lineNo) === "string" ? { value: yamlScalar(kv.value), line: lineNo } : flowValue(kv.value, lineNo);
}

// ---------- TOML subset ----------

export function parseToml(text) {
  const root = Object.create(null);
  let current = root;
  const lines = text.split("\n");
  for (let n = 0; n < lines.length; n++) {
    let line = lines[n].replace(/\r$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("[")) {
      const end = line.indexOf("]");
      const name = line.slice(1, end < 0 ? undefined : end).replace(/^\[/, "").replace(/\]$/, "").trim();
      current = root;
      for (const part of name.split(".")) {
        const k = yamlScalar(part);
        // RPG-09: define the child as an own property. Plain assignment of "__proto__"
        // on an ordinary object goes through Object.prototype.__proto__ and can leave
        // current undefined, which then throws and used to drop the rest of the file.
        if (!Object.hasOwn(current, k) || typeof current[k] !== "object" || current[k] === null || Array.isArray(current[k])) {
          Object.defineProperty(current, k, { value: Object.create(null), enumerable: true, writable: true, configurable: true });
        }
        current = current[k];
      }
      continue;
    }
    const eq = line.indexOf("=");
    if (eq < 0) continue;
    const key = yamlScalar(line.slice(0, eq));
    let value = line.slice(eq + 1).trim();
    if (value.startsWith('"') || value.startsWith("'")) {
      const q = value[0];
      const end = value.indexOf(q, 1);
      value = end > 0 ? value.slice(1, end) : value.slice(1);
    } else {
      const hash = value.indexOf(" #");
      if (hash >= 0) value = value.slice(0, hash).trim();
    }
    // RPG-09: value nodes have a null prototype, and the key is stored as an own
    // property, so a later table path through "__proto__" cannot reach Object.prototype.
    const node = Object.create(null);
    node.value = value;
    node.line = n + 1;
    Object.defineProperty(current, key, { value: node, enumerable: true, writable: true, configurable: true });
  }
  return root;
}

// ---------- helpers ----------

function scalar(node) {
  if (node === null || node === undefined) return null;
  if (typeof node === "string") return node;
  if (typeof node === "number" || typeof node === "boolean") return String(node);
  if (typeof node === "object" && !Array.isArray(node) && "value" in node && Object.keys(node).length <= 2) return String(node.value);
  return null;
}

function nodeLine(node, fallback) {
  if (node && typeof node === "object" && !Array.isArray(node) && typeof node.line === "number") return node.line;
  return fallback;
}

function listOf(node) {
  if (Array.isArray(node)) return node;
  return null;
}

function getKey(obj, names) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return undefined;
  for (const n of names) if (Object.prototype.hasOwnProperty.call(obj, n)) return obj[n];
  return undefined;
}

function hasKey(obj, names) {
  return getKey(obj, names) !== undefined;
}

const PLACEHOLDER = /^(?:|null|none|undefined|changeme|change_me|placeholder|example|dummy|redacted|xxx+|\*+|<[^>]*>|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|rt_\.\.\.|rt\.\.\.|sk\.\.\.|your[_-].*|secret[_-]?value|secret[_-]?here|api[_-]?key|.*_here|process\.env\..*|os\.environ.*|os\.getenv.*|env\..*)$/i;

function isPlaceholder(v) {
  if (v === null || v === undefined) return true;
  const s = String(v).trim();
  if (s.length < 6) return true;
  if (PLACEHOLDER.test(s)) return true;
  if (/your[_-]?token|example|placeholder|redacted|\.\.\./i.test(s)) return true;
  return false;
}

const TOKEN_PATTERNS = [
  { re: /\brt_[A-Za-z0-9]{16,}\b/g, what: "Runta token" },
  { re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g, what: "model provider key" },
  { re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, what: "GitHub token" },
  { re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g, what: "GitHub token" },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, what: "cloud access key id" },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, what: "chat token" },
];

const METADATA_HOSTS = new Set(["169.254.169.254", "metadata.google.internal", "metadata.goog", "169.254.170.2", "fd00:ec2::254", "[fd00:ec2::254]"]);

function normHost(h) {
  return String(h).trim().replace(/\.$/, "").toLowerCase();
}

function isBroadHost(h) {
  const s = normHost(h);
  return s === "*" || s === "*.*" || s === "**" || s === "0.0.0.0/0" || s === "::/0" || s === "0.0.0.0" || s === "::" || /^\*\.?$/.test(s) || s === "*.com" || /^\*\.[a-z]+$/.test(s);
}

function metadataMatch(h) {
  const s = normHost(h);
  if (METADATA_HOSTS.has(s)) return true;
  if (s.startsWith("169.254.169.254")) return true;
  if (/^169\.254\.0\.0\/1[0-6]$/.test(s)) return true;
  if (s === "169.254.0.0/16") return true;
  return false;
}

function urlShaped(h) {
  const s = String(h).trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return true;
  if (s.includes("/") && !/\/\d{1,2}$/.test(s)) return true;
  if (/^[^:]+:\d+$/.test(s) && !s.includes("::")) return true;
  if (s.includes("?")) return true;
  return false;
}

function isLocalOrMockHost(url) {
  const m = /^http:\/\/(\[[^\]]+\]|[^\/:]+)/i.exec(url);
  if (!m) return false;
  const h = m[1].toLowerCase();
  if (h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "0.0.0.0") return true;
  if (/\.(test|example|invalid|localhost)$/.test(h)) return true;
  if (!h.includes(".")) return true;
  if (h.startsWith("mock") || h.includes("mock-")) return true;
  return false;
}

function isHttpUrl(h) {
  return /^http:\/\//i.test(String(h).trim());
}

// ---------- structured config checks ----------

function checkHostList(list, file, col, ctx, kind) {
  if (!Array.isArray(list)) return;
  for (const item of list) {
    const v = scalar(item);
    if (v === null) continue;
    const line = nodeLine(item, 1);
    if (isBroadHost(v)) {
      col.add("RPG002", file, line, "The " + kind + " entry " + JSON.stringify(v) + " matches every host, so the allowlist does not limit egress.");
    }
    if (metadataMatch(v)) {
      col.add("RPG004", file, line, "The " + kind + " entry " + JSON.stringify(v) + " names a cloud metadata address.");
    }
    if (urlShaped(v)) {
      const extra = isHttpUrl(v) ? " It also uses plain HTTP." : "";
      col.add("RPG003", file, line, "The " + kind + " entry " + JSON.stringify(v) + " is written as a URL. Runta egress entries are hostnames, wildcard host patterns, IP addresses, or CIDR ranges." + extra);
    }
  }
  void ctx;
}

function checkEgressObject(obj, file, col, line, state) {
  const mode = scalar(getKey(obj, ["mode"]));
  const allowed = listOf(getKey(obj, ["allowed_hosts", "allowedHosts", "allow"]));
  const denied = listOf(getKey(obj, ["denied_hosts", "deniedHosts", "deny"]));
  const looksEgress = mode !== null || allowed !== null || denied !== null || hasKey(obj, ["allowed_hosts", "allowedHosts", "denied_hosts", "deniedHosts"]);
  if (!looksEgress) return false;
  const m = mode === null ? (allowed !== null && denied === null ? "allowlist" : denied !== null && allowed === null ? "denylist" : null) : mode.toLowerCase();
  if (m !== "allowlist" && m !== "denylist") return false;
  if (m === "allowlist" && state) state.allowlistFound = true;
  if (m === "denylist") {
    const n = denied ? denied.length : 0;
    if (state && state.schemaFile) {
      col.add("RPG001", file, line, "The API schema default egress mode is denylist" + (n === 0 ? " with no denied hosts" : "") + ", which allows all hosts unless a runtime sets an allowlist.", "info");
      return true;
    }
    col.add("RPG001", file, line, n === 0 ? "Egress mode is denylist with no denied hosts. Runta documents this as the default open policy, which allows all hosts." : "Egress mode is denylist, which allows every host except the " + n + " denied entries. Use allowlist mode to reach only named hosts.");
    if (denied) {
      for (const item of denied) {
        const v = scalar(item);
        if (v !== null && urlShaped(v)) col.add("RPG003", file, nodeLine(item, line), "The denied host entry " + JSON.stringify(v) + " is written as a URL. Runta egress entries are hostnames, not URLs.");
      }
    }
  } else {
    if (!allowed || allowed.length === 0) {
      col.add("RPG005", file, line, "Egress mode is allowlist but the allowed host list is empty, so the runtime cannot reach any host. Confirm this is intended.", "info");
    } else {
      checkHostList(allowed, file, col, null, "allowed host");
    }
  }
  return true;
}

function checkTcpAllowlist(list, file, col) {
  if (!Array.isArray(list)) return;
  for (const item of list) {
    const v = scalar(item);
    if (v === null) continue;
    const line = nodeLine(item, 1);
    const s = v.trim();
    if (s.includes("*") || s === "0.0.0.0/0" || !/^[^\s:]+:\d{1,5}$/.test(s)) {
      col.add("RPG006", file, line, "The raw TCP allowlist entry " + JSON.stringify(v) + " is not an exact FQDN:port destination.");
    }
    if (metadataMatch(s.split(":")[0])) col.add("RPG004", file, line, "The raw TCP allowlist entry " + JSON.stringify(v) + " names a cloud metadata address.");
  }
}

function checkTlsPassthrough(list, file, col) {
  if (!Array.isArray(list)) return;
  for (const item of list) {
    const v = scalar(item);
    if (v === null) continue;
    if (isBroadHost(v)) col.add("RPG007", file, nodeLine(item, 1), "The TLS passthrough entry " + JSON.stringify(v) + " matches every host, which turns off secret injection and capture for all HTTPS egress.");
  }
}

const SECRET_NAME = /(?:secret|token|password|passwd|api[_-]?key|apikey|credential|private[_-]?key|access[_-]?key)/i;

function checkEnvVars(obj, file, col) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return;
  for (const k of Object.keys(obj)) {
    const v = scalar(obj[k]);
    if (v === null) continue;
    if (SECRET_NAME.test(k) && !isPlaceholder(v) && !/^\$/.test(v)) {
      col.add("RPG012", file, nodeLine(obj[k], 1), "Environment variable " + JSON.stringify(k) + " holds a literal value. Runta documents runtime environment variables as non secret, so store credentials as Runta secrets instead.");
    }
  }
}

function checkSecretStub(obj, file, col, line) {
  const host = scalar(getKey(obj, ["host", "host_pattern", "hostPattern"]));
  const secret = getKey(obj, ["secret", "credential", "secret_id", "secretId"]);
  if (host === null || secret === undefined) return false;
  const p = getKey(obj, ["path", "path_pattern", "pathPattern"]);
  const pv = scalar(p);
  if (p === undefined || pv === null || pv === "" || pv === "*" || pv === "/*" || pv === "**") {
    col.add("RPG013", file, line, "This secret stub has no specific path" + (pv ? " (" + JSON.stringify(pv) + ")" : "") + ". The CLI defaults the path to all paths, so the credential is injected on every path of the host.");
  }
  const action = scalar(getKey(obj, ["action"]));
  if (action && action.toLowerCase() === "query") {
    col.add("RPG018", file, line, "This secret stub injects the credential into the query string, where it is more likely to be logged by servers and proxies.");
  }
  if (/^http:\/\//i.test(host)) {
    col.add("RPG014", file, line, "This secret stub targets a plain HTTP destination, so the injected credential would travel unencrypted.");
  }
  const h = host.replace(/^https?:\/\//i, "");
  if (isBroadHost(h) || h.startsWith("*.")) {
    col.add("RPG015", file, line, "This secret stub host " + JSON.stringify(host) + " is a wildcard, so the credential can be injected on more than one destination.");
  }
  return true;
}

function checkImage(obj, file, col) {
  const img = getKey(obj, ["image"]);
  const v = scalar(img);
  if (v === null) return;
  const s = v.trim().toLowerCase();
  if (s === "latest" || s.endsWith(":latest") || s === "*" || s === "") {
    col.add("RPG021", file, keyLine(obj, ["image"], nodeLine(img, 1)), "The runtime image " + JSON.stringify(v) + " is not pinned to a specific image.");
  }
}

function checkInstallEgress(obj, file, col) {
  const ie = getKey(obj, ["install_egress"]);
  if (ie === undefined) return;
  const v = scalar(ie);
  if (v !== null && v.trim() === "*") {
    col.add("RPG002", file, nodeLine(ie, 1), "install_egress is \"*\", which allows all outbound traffic during install. Runta documents this as the default.");
  }
}

function checkMcpServer(name, obj, file, col, line) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return;
  const url = scalar(getKey(obj, ["url", "serverUrl", "httpUrl"]));
  const looksRunta = /runta/i.test(name) || (url !== null && /runta\.com/i.test(url));
  if (!looksRunta) return;
  if (url !== null) {
    line = keyLine(obj, ["url", "serverUrl", "httpUrl"], line);
    if (/^http:\/\//i.test(url)) col.add("RPG030", file, line, "The Runta MCP server URL uses plain HTTP.");
    let u = null;
    try { u = new URL(url); } catch { u = null; }
    if (!u) {
      col.add("RPG032", file, line, "The Runta MCP server URL could not be parsed.");
    } else if (u.hostname.toLowerCase() !== "mcp.runta.com" || u.pathname.replace(/\/$/, "") !== "/mcp") {
      col.add("RPG032", file, line, "The Runta MCP server URL does not match the documented endpoint https://mcp.runta.com/mcp.");
    }
  }
  const headers = getKey(obj, ["headers", "requestHeaders"]);
  if (headers && typeof headers === "object" && !Array.isArray(headers)) {
    for (const hk of Object.keys(headers)) {
      if (hk.toLowerCase() !== "authorization") continue;
      const hv = scalar(headers[hk]);
      const hline = keyLine(headers, [hk], nodeLine(headers[hk], line));
      if (hv !== null && /^bearer\s+\S+/i.test(hv.trim()) && !isPlaceholder(hv.trim().replace(/^bearer\s+/i, ""))) {
        col.add("RPG031", file, hline, "The Runta MCP config stores a literal bearer token in a header. Keep the token out of config files.");
      }
    }
  }
  const type = scalar(getKey(obj, ["type", "transport"]));
  if (type && !/^(http|streamable-http|streamable_http|streamablehttp)$/i.test(type)) {
    col.add("RPG034", file, line, "The Runta MCP server is configured with transport " + JSON.stringify(type) + ". The docs say the server uses Streamable HTTP.");
  }
  if (hasKey(obj, ["command"])) {
    col.add("RPG034", file, line, "The Runta MCP server is configured as a local command. The docs describe a remote Streamable HTTP server.");
  }
  const auth = getKey(obj, ["auth"]);
  const scopes = auth && typeof auth === "object" ? listOf(getKey(auth, ["scopes"])) : listOf(getKey(obj, ["scopes"]));
  if (scopes) {
    for (const s of scopes) {
      if (scalar(s) === "runtime:manage") {
        col.add("RPG033", file, nodeLine(s, line), "The Runta MCP config requests runtime:manage, which can create, change, and delete runtimes and run commands.");
      }
    }
  }
}

function walkStructured(value, file, col, depth, state, keyName, line) {
  if (depth > MAX_NESTING || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    if (keyName === "tcp_allowlist" || keyName === "tcpAllowlist") checkTcpAllowlist(value, file, col);
    if (keyName === "tls_passthrough_hosts" || keyName === "tlsPassthroughHosts") checkTlsPassthrough(value, file, col);
    for (const item of value) walkStructured(item, file, col, depth + 1, state, null, line);
    return;
  }
  const ln = nodeLine(value, line || 1);
  checkEgressObject(value, file, col, ln, state);
  checkSecretStub(value, file, col, ln);
  const egressRules = getKey(value, ["egress_rules", "egressRules"]);
  if (Array.isArray(egressRules) && hasKey(value, ["secret_id", "secretId"])) {
    for (const rule of egressRules) {
      if (!rule || typeof rule !== "object" || Array.isArray(rule)) continue;
      const action = scalar(getKey(rule, ["action"]));
      if (action && action.toLowerCase() === "query") {
        col.add("RPG018", file, nodeLine(rule, ln), "This secret injection rule injects the credential into the query string, where it is more likely to be logged by servers and proxies.");
      }
      const hp = scalar(getKey(rule, ["host_pattern", "hostPattern"]));
      if (hp && isBroadHost(hp.replace(/^https?:\/\//i, ""))) {
        col.add("RPG015", file, nodeLine(rule, ln), "This secret injection rule host " + JSON.stringify(hp) + " matches every host.");
      }
    }
  }
  checkImage(value, file, col);
  checkInstallEgress(value, file, col);
  const env = getKey(value, ["environment_variables", "environmentVariables"]);
  if (env) checkEnvVars(env, file, col);
  for (const mk of ["mcpServers", "mcp_servers", "servers", "context_servers"]) {
    const servers = value[mk];
    if (servers && typeof servers === "object" && !Array.isArray(servers)) {
      for (const name of Object.keys(servers)) checkMcpServer(name, servers[name], file, col, ln);
    }
  }
  // token in config.toml
  for (const k of Object.keys(value)) {
    const child = value[k];
    if (k.toLowerCase() === "token" && state.isRuntaConfig) {
      const v = scalar(child);
      if (v !== null && !isPlaceholder(v)) col.add("RPG010", file, nodeLine(child, ln), "A Runta token is stored literally in a config file. Prefer RUNTA_TOKEN from the environment and keep the file out of source control.");
    }
    if (k.toLowerCase() === "endpoint" && state.isRuntaConfig) {
      const v = scalar(child);
      if (v !== null && /^http:\/\//i.test(v) && !isLocalOrMockHost(v)) {
        col.add("RPG040", file, nodeLine(child, ln), "The Runta API endpoint uses plain HTTP to a non local host.");
      }
    }
    walkStructured(child, file, col, depth + 1, state, k, nodeLine(child, ln));
  }
}

// ---------- text checks ----------

function eachMatch(text, re, fn) {
  re.lastIndex = 0;
  let m;
  let guard = 0;
  while ((m = re.exec(text)) !== null) {
    fn(m);
    if (m[0] === "") re.lastIndex++;
    if (++guard > 200000) break;
  }
}

function lineTextAt(text, index) {
  let s = text.lastIndexOf("\n", index - 1) + 1;
  let e = text.indexOf("\n", index);
  if (e < 0) e = text.length;
  return text.slice(s, e);
}

function checkTokens(text, file, col, starts, kind) {
  for (const p of TOKEN_PATTERNS) {
    eachMatch(text, p.re, (m) => {
      const lt = lineTextAt(text, m.index);
      if (kind === "doc" && /^\s*(?:export\s+)?RUNTA_TOKEN\s*=\s*rt\.\.\./.test(lt)) return;
      col.add("RPG010", file, lineOf(starts, m.index), "A literal " + p.what + " appears here. The value is not shown.");
    });
  }
}

function balanced(text, openIdx, maxLen) {
  let depth = 0;
  let inStr = false;
  let q = "";
  const end = Math.min(text.length, openIdx + maxLen);
  for (let i = openIdx; i < end; i++) {
    const c = text[i];
    if (inStr) {
      if (c === "\\") { i++; continue; }
      if (c === q) inStr = false;
      continue;
    }
    if (c === '"' || c === "'" || c === "\`") { inStr = true; q = c; continue; }
    if (c === "(" || c === "{" || c === "[") depth++;
    else if (c === ")" || c === "}" || c === "]") {
      depth--;
      if (depth === 0) return text.slice(openIdx, i + 1);
    }
  }
  return text.slice(openIdx, end);
}

function stringLiterals(s) {
  const out = [];
  const re = /(["'\`])((?:\\.|(?!\1)[^\\\n])*)\1/g;
  let m;
  while ((m = re.exec(s)) !== null) out.push({ value: m[2], index: m.index });
  return out;
}

function checkCode(text, file, col, starts, state, kind) {
  const isRunta = /\brunta\b|@runta\//i.test(text);
  if (isRunta) state.mentionsRunta = true;

  // egress policies in SDK calls
  eachMatch(text, /(?:set_policy|setPolicy)\s*\(/g, (m) => {
    const open = text.indexOf("(", m.index);
    const call = balanced(text, open, 4000);
    const modeM = /(?:mode\s*[=:]\s*(?:EgressMode\.)?["']?(allowlist|denylist)|EgressMode\.(ALLOWLIST|DENYLIST)|\b(ALLOWLIST|DENYLIST)\b)/i.exec(call);
    const mode = modeM ? (modeM[1] || modeM[2] || modeM[3]).toLowerCase() : null;
    const line = lineOf(starts, m.index);
    const allowedM = /(?:allowed_hosts|allowedHosts)\s*[=:]\s*\[([^\]]*)\]/.exec(call);
    const deniedM = /(?:denied_hosts|deniedHosts)\s*[=:]\s*\[([^\]]*)\]/.exec(call);
    if (mode === "denylist" || (mode === null && /EgressPolicy\s*\(\s*\)/.test(text.slice(m.index, m.index + call.length + 20)) && !allowedM)) {
      const n = deniedM ? stringLiterals(deniedM[1]).length : 0;
      col.add("RPG001", file, line, n === 0 ? "This egress policy uses denylist mode with no denied hosts, the default open policy that allows all hosts." : "This egress policy uses denylist mode, which allows every host except the denied entries.");
      return;
    }
    if (mode === "allowlist" || allowedM) {
      state.hasAllowlist = true;
      if (allowedM) {
        for (const lit of stringLiterals(allowedM[1])) {
          const v = lit.value;
          const l2 = lineOf(starts, m.index + open + allowedM.index + lit.index);
          if (isBroadHost(v)) col.add("RPG002", file, l2, "The allowed host " + JSON.stringify(v) + " matches every host.");
          if (metadataMatch(v)) col.add("RPG004", file, l2, "The allowed host " + JSON.stringify(v) + " names a cloud metadata address.");
          if (urlShaped(v)) col.add("RPG003", file, l2, "The allowed host " + JSON.stringify(v) + " is written as a URL. Runta egress entries are hostnames, not URLs." + (isHttpUrl(v) ? " It also uses plain HTTP." : ""));
        }
      }
    }
  });
  // default EgressPolicy() with no args
  eachMatch(text, /(?:set_policy|setPolicy)\s*\(\s*EgressPolicy\s*\(\s*\)\s*\)/g, (m) => {
    col.add("RPG001", file, lineOf(starts, m.index), "This call resets egress to EgressPolicy(), the default open denylist policy.");
  });
  eachMatch(text, /setPolicy\s*\(\s*\{\s*mode\s*:\s*["']denylist["']\s*,\s*allowedHosts\s*:\s*\[\s*\]\s*,\s*deniedHosts\s*:\s*\[\s*\]\s*,?\s*\}\s*\)/g, (m) => {
    col.add("RPG001", file, lineOf(starts, m.index), "This call resets egress to the default open denylist policy.");
  });

  // runtime creation and checkpoints
  if (/(?:runtimes\.create|runtime\.restore|\.restore)\s*\(/.test(text) && isRunta) state.createsRuntime.push(file);
  if (/checkpoints\.create\s*\(|checkpoint\s+create\b/.test(text)) state.hasCheckpoint = true;

  // egress policy passed at creation
  eachMatch(text, /runtimes\.create\s*\(/g, (m) => {
    const call = balanced(text, text.indexOf("(", m.index), 4000);
    if (/egress_policy|egressPolicy/.test(call)) state.createWithEgress = true;
    const img = /\bimage\s*[=:]\s*(["'])([^"']*)\1/.exec(call);
    if (img && (img[2].toLowerCase() === "latest" || img[2].toLowerCase().endsWith(":latest"))) {
      col.add("RPG021", file, lineOf(starts, m.index), "The runtime image " + JSON.stringify(img[2]) + " is not pinned.");
    }
    const tcp = /(?:tcp_allowlist|tcpAllowlist)\s*[=:]\s*\[([^\]]*)\]/.exec(call);
    if (tcp) {
      for (const lit of stringLiterals(tcp[1])) {
        const s = lit.value.trim();
        if (s.includes("*") || !/^[^\s:]+:\d{1,5}$/.test(s)) col.add("RPG006", file, lineOf(starts, m.index), "The raw TCP allowlist entry " + JSON.stringify(s) + " is not an exact FQDN:port destination.");
        if (metadataMatch(s.split(":")[0])) col.add("RPG004", file, lineOf(starts, m.index), "The raw TCP allowlist entry " + JSON.stringify(s) + " names a cloud metadata address.");
      }
    }
    const env = /(?:environment_variables|environmentVariables|env)\s*[=:]\s*\{([^}]*)\}/.exec(call);
    if (env && /environment_variables|environmentVariables/.test(env[0])) {
      const pair = /(["']?)([A-Za-z_][A-Za-z0-9_]*)\1\s*:\s*(["'])([^"']*)\3/g;
      let pm;
      while ((pm = pair.exec(env[1])) !== null) {
        if (SECRET_NAME.test(pm[2]) && !isPlaceholder(pm[4])) col.add("RPG012", file, lineOf(starts, m.index), "Runtime environment variable " + JSON.stringify(pm[2]) + " holds a literal value. Runtime environment variables are documented as non secret.");
      }
    }
  });

  // secrets.set literal
  eachMatch(text, /\bsecrets\.set\s*\(/g, (m) => {
    const open = text.indexOf("(", m.index);
    const call = balanced(text, open, 2000);
    const lits = stringLiterals(call);
    // first literal is the name; second positional literal or value= literal is the value
    const named = /\b(?:value|val)\s*[=:]\s*(["'])([^"']*)\1/.exec(call);
    let val = null;
    if (named) val = named[2];
    else if (lits.length >= 2) {
      // ensure the second literal is positional, not a keyword value of another name
      const before = call.slice(0, lits[1].index).trimEnd();
      const between = call.slice(lits[0].index + lits[0].value.length + 2, lits[1].index);
      if (/,$/.test(before) && /^\s*,\s*$/.test(between)) val = lits[1].value;
    }
    if (val !== null && !isPlaceholder(val)) {
      col.add("RPG011", file, lineOf(starts, m.index), "secrets.set stores a literal secret value in source code. Read it from the environment instead.");
    }
  });

  // secret stubs
  eachMatch(text, /(?:set_secret_stub|setSecretStub|set_default_secret_stub|setDefaultSecretStub)\s*\(/g, (m) => {
    const open = text.indexOf("(", m.index);
    const call = balanced(text, open, 3000);
    const line = lineOf(starts, m.index);
    const before = text.slice(Math.max(0, m.index - 40), m.index);
    // API reference signatures such as set_secret_stub(url: str, path: str | None = None) are not calls.
    if (/\b(?:async\s+)?def\s+$/.test(before) || /^\(\s*[A-Za-z_]\w*\s*:\s*[A-Za-z_]/.test(call) || /^\(\s*\)/.test(call)) return;
    const lits = stringLiterals(call);
    const url = lits.length ? lits[0].value : null;
    const pathM = /\bpath\s*[=:]\s*(["'])([^"']*)\1/.exec(call);
    const pv = pathM ? pathM[2] : null;
    if (!pathM || pv === "" || pv === "*" || pv === "/*") {
      col.add("RPG013", file, line, "This secret stub has no specific path, so the credential is injected on every path of the host.");
    }
    if (url && /^http:\/\//i.test(url)) col.add("RPG014", file, line, "This secret stub targets a plain HTTP destination.");
    if (url) {
      const h = url.replace(/^https?:\/\//i, "").split("/")[0];
      if (isBroadHost(h) || h.startsWith("*.")) col.add("RPG015", file, line, "This secret stub host " + JSON.stringify(h) + " is a wildcard.");
    }
  });

  // retries
  eachMatch(text, /\b(retry_max_attempts|retryMaxAttempts)\s*[=:]\s*(-?\d+)/g, (m) => {
    const n = Number(m[2]);
    if (n > 16 || n < 1) col.add("RPG022", file, lineOf(starts, m.index), m[1] + " is " + n + ". The Python SDK accepts 1 to 16.");
  });
  eachMatch(text, /\b(?:timeout|timeoutSecs|timeout_secs|timeoutMs)\s*[=:]\s*(None|null|0|float\(["']inf["']\)|Infinity|math\.inf)(?![\w.])/g, (m) => {
    const lt = lineTextAt(text, m.index);
    if (/^\s*(?:>>>|\.\.\.|\*)/.test(lt)) return;
    if (/_http\.execute\(/.test(text.slice(Math.max(0, m.index - 300), m.index))) return;
    if (/exec|boot|wait/i.test(lt) || /exec|boot/i.test(text.slice(Math.max(0, m.index - 200), m.index))) {
      col.add("RPG023", file, lineOf(starts, m.index), "A timeout is set to " + m[1] + ", which removes the time limit.");
    }
  });

  // exec without timeout (info), only in Runta files
  if (isRunta && kind === "code") {
    eachMatch(text, /\.exec(?:_detached)?\s*\(/g, (m) => {
      const open = text.indexOf("(", m.index);
      const call = balanced(text, open, 3000);
      if (!/timeout/i.test(call)) {
        const lt = lineTextAt(text, m.index).trim();
        const isDocExample = /^\s*["'`].*\.exec(?:_detached)?\s*\(.*["'`],?\s*$/.test(lt) || /^(?:>>>|\.\.\.)/.test(lt) || /^\*/.test(lt) || /\bdef\s+exec/.test(lt) || /(?:\bself\._runtime\.|#runtime\.)exec\s*\(/.test(lt);
        if (!isDocExample) state.execNoTimeout.push({ file, line: lineOf(starts, m.index) });
      }
    });
  }

  // unbounded retry loops around runta calls
  if (isRunta) {
    eachMatch(text, /\bwhile\s+(?:True|true|1)\s*[:{]/g, (m) => {
      const block = text.slice(m.index, m.index + 1500);
      if (/\brunta|runtime|checkpoint/i.test(block) && !/\b(?:break|return|raise|throw|attempt|tries|max_attempts|maxAttempts)\b/.test(block)) {
        col.add("RPG024", file, lineOf(starts, m.index), "This loop retries Runta calls with no visible attempt limit or exit.");
      }
    });
  }

  // logging credentials
  eachMatch(text, /\b(?:print|console\.(?:log|info|debug|error|warn)|logging\.(?:info|debug|warning|error)|logger\.(?:info|debug|warning|error))\s*\(([^)\n]{0,300})\)/g, (m) => {
    const args = m[1];
    if (/\bRUNTA_TOKEN\b/.test(args) && !/["'][^"']*RUNTA_TOKEN[^"']*["']\s*[,)]?\s*$/.test(args.trim() + ")")) {
      const stripped = args.replace(/(["'\`])(?:\\.|(?!\1).)*\1/g, "");
      if (/\bRUNTA_TOKEN\b/.test(stripped) || /process\.env\.RUNTA_TOKEN|os\.environ|os\.getenv/.test(args)) {
        col.add("RPG016", file, lineOf(starts, m.index), "This statement prints or logs RUNTA_TOKEN. Docs say to keep API keys out of shared logs.");
      }
    }
  });

  // command line token
  eachMatch(text, /--token(?:\s+|=)(["']?)([^\s"'\\]+)\1/g, (m) => {
    const v = m[2];
    if (!/^\$/.test(v) && !isPlaceholder(v) && /runta/i.test(lineTextAt(text, m.index))) {
      col.add("RPG017", file, lineOf(starts, m.index), "A token is passed on the command line with --token, where it can land in shell history or process listings.");
    }
  });

  // endpoint http
  eachMatch(text, /(?:endpoint\s*[=:]\s*|RUNTA_ENDPOINT\s*=\s*)(["']?)(http:\/\/[^\s"']+)\1/g, (m) => {
    if (!isLocalOrMockHost(m[2])) {
      col.add("RPG040", file, lineOf(starts, m.index), "The Runta API endpoint " + JSON.stringify(m[2].replace(/\/\/[^@]*@/, "//")) + " uses plain HTTP to a non local host.");
    }
  });

  // inline env secrets in exec env
  if (isRunta) {
    eachMatch(text, /\benv\s*[=:]\s*\{([^}]{0,2000})\}/g, (m) => {
      const pair = /(["']?)([A-Za-z_][A-Za-z0-9_]*)\1\s*:\s*(["'])([^"']*)\3/g;
      let pm;
      while ((pm = pair.exec(m[1])) !== null) {
        if (SECRET_NAME.test(pm[2]) && !isPlaceholder(pm[4]) && !/^\$/.test(pm[4])) {
          col.add("RPG012", file, lineOf(starts, m.index), "Command environment variable " + JSON.stringify(pm[2]) + " holds a literal secret, which places the real credential inside the runtime.");
        }
      }
    });
  }
}

function checkShell(text, file, col, starts, state, kind) {
  const isRunta = /\brunta\b/i.test(text);
  if (isRunta) state.mentionsRunta = true;
  const logical = text.replace(/\\\r?\n/g, (s) => " ".repeat(s.length));
  eachMatch(logical, /\brunta\s+egress\s+set\b([^\n]*)/g, (m) => {
    const rest = m[1];
    const line = lineOf(starts, m.index);
    const modeM = /--mode(?:\s+|=)(allowlist|denylist)/.exec(rest);
    const mode = modeM ? modeM[1] : null;
    if (mode === "denylist" || (mode === null && !/--allow\b/.test(rest) && !/-f\b|--file\b/.test(rest))) {
      const deny = /--deny\b/.test(rest);
      col.add("RPG001", file, line, deny ? "This command sets denylist mode, which allows every host except the denied entries." : "This command sets denylist mode with no denied hosts, the default open policy that allows all hosts.");
      return;
    }
    if (mode === "allowlist" || /--allow\b/.test(rest)) {
      state.hasAllowlist = true;
      const after = rest.replace(/^.*?--allow\b/, "");
      const stop = after.search(/\s--(?!allow)/);
      const hostsPart = stop >= 0 ? after.slice(0, stop) : after;
      const toks = hostsPart.match(/'[^']*'|"[^"]*"|\S+/g) || [];
      for (const t of toks) {
        const v = t.replace(/^['"]|['"]$/g, "");
        if (v.startsWith("-")) continue;
        if (isBroadHost(v)) col.add("RPG002", file, line, "The allowed host " + JSON.stringify(v) + " matches every host.");
        if (metadataMatch(v)) col.add("RPG004", file, line, "The allowed host " + JSON.stringify(v) + " names a cloud metadata address.");
        if (urlShaped(v)) col.add("RPG003", file, line, "The allowed host " + JSON.stringify(v) + " is written as a URL. Runta egress entries are hostnames, not URLs." + (isHttpUrl(v) ? " It also uses plain HTTP." : ""));
      }
    }
  });
  eachMatch(logical, /\brunta\s+run\b([^\n]*)/g, (m) => {
    state.createsRuntime.push(file);
    const pub = /(?:-p|--publish)(?:\s+|=)["']?(\d+)\/(https?)["']?/g;
    let pm;
    while ((pm = pub.exec(m[1])) !== null) {
      if (pm[2] === "http") col.add("RPG041", file, lineOf(starts, m.index), "Port " + pm[1] + " is published with plain HTTP ingress.");
    }
  });
  if (/\brunta\s+checkpoint\s+create\b/.test(logical)) state.hasCheckpoint = true;
  eachMatch(logical, /\brunta\s+secret\s+set\b([^\n]*)/g, (m) => {
    const rest = m[1];
    const line = lineOf(starts, m.index);
    if (/--value(?:\s+|=)/.test(rest) && !/--value-env|--value-stdin/.test(rest)) {
      col.add("RPG017", file, line, "A secret value is passed with --value on the command line.");
    }
    const vm = /--value(?:\s+|=)(["']?)([^\s"']+)\1/.exec(rest);
    if (vm && !/--value-env|--value-stdin/.test(vm[0]) && !isPlaceholder(vm[2])) {
      col.add("RPG011", file, line, "A literal secret value is passed on the command line, where it can land in shell history.");
    }
  });
  eachMatch(logical, /\brunta\s+secret\s+rule\s+set\b([^\n]*)/g, (m) => {
    const rest = m[1];
    if (/-f\b|--file\b/.test(rest)) return;
    const line = lineOf(starts, m.index);
    const pm = /--path(?:\s+|=)(["']?)([^\s"']*)\1/.exec(rest);
    if (!pm || pm[2] === "" || pm[2] === "*" || pm[2] === "/*") {
      col.add("RPG013", file, line, "This secret rule has no specific --path. The CLI defaults the path to all paths.");
    }
    const hm = /--host(?:\s+|=)(["']?)([^\s"']+)\1/.exec(rest);
    if (hm) {
      if (/^http:\/\//i.test(hm[2])) col.add("RPG014", file, line, "This secret rule targets a plain HTTP host.");
      const h = hm[2].replace(/^https?:\/\//i, "");
      if (isBroadHost(h) || h.startsWith("*.")) col.add("RPG015", file, line, "This secret rule host " + JSON.stringify(hm[2]) + " is a wildcard.");
    }
  });
  eachMatch(logical, /\brunta\b[^\n]*--token(?:\s+|=)(["']?)([^\s"'\\]+)\1/g, (m) => {
    const v = m[2];
    if (!/^\$/.test(v) && !isPlaceholder(v)) col.add("RPG017", file, lineOf(starts, m.index), "A token is passed on the command line with --token.");
  });
  eachMatch(logical, /\bexport\s+RUNTA_TOKEN\s*=\s*(["']?)([^\s"']+)\1/g, (m) => {
    if (!isPlaceholder(m[2]) && !/^\$/.test(m[2]) && kind !== "doc") {
      col.add("RPG010", file, lineOf(starts, m.index), "RUNTA_TOKEN is assigned a literal value in a script. The value is not shown.");
    }
  });
  eachMatch(logical, /RUNTA_ENDPOINT\s*=\s*(["']?)(http:\/\/[^\s"']+)\1/g, (m) => {
    if (!isLocalOrMockHost(m[2])) col.add("RPG040", file, lineOf(starts, m.index), "RUNTA_ENDPOINT uses plain HTTP to a non local host.");
  });
  eachMatch(logical, /\bclaude\s+mcp\s+add\b([^\n]*)/g, (m) => {
    if (!/runta/i.test(m[1])) return;
    const line = lineOf(starts, m.index);
    if (/http:\/\/[^\s]*runta/i.test(m[1])) col.add("RPG030", file, line, "The Runta MCP server is added with a plain HTTP URL.");
    if (/--header\s+["']?Authorization:\s*Bearer\s+(?!rt\.\.\.|\$|<)[^\s"']{8,}/i.test(m[1])) col.add("RPG031", file, line, "The Runta MCP server is added with a literal bearer token header.");
    const tm = /--transport(?:\s+|=)(\S+)/.exec(m[1]);
    if (tm && !/^https?$/.test(tm[1])) col.add("RPG034", file, line, "The Runta MCP server is added with transport " + JSON.stringify(tm[1]) + ".");
  });
  void kind;
}

function checkManifest(text, file, col, starts, base) {
  if (base === "package.json") {
    const parsed = parseJson(text);
    if (!parsed.ok || !parsed.value || typeof parsed.value !== "object") return;
    for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      const deps = parsed.value[field];
      if (!deps || typeof deps !== "object") continue;
      for (const name of Object.keys(deps)) {
        if (name !== "@runta/runta-sdk" && name !== "@runta/runta-cli" && name !== "@runta/computesdk") continue;
        const v = String(deps[name]).trim();
        if (/^(?:\*|latest|x|)$/i.test(v) || /^[~^]/.test(v) || /^(?:>=|>)/.test(v)) {
          const idx = text.indexOf('"' + name + '"');
          col.add("RPG025", file, idx >= 0 ? lineOf(starts, idx) : 1, name + " is declared as " + JSON.stringify(v) + ", which is not an exact version.");
        }
      }
    }
    return;
  }
  if (/^requirements.*\.txt$/.test(base) || base === "pyproject.toml") {
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      const m = /^\s*["']?runta-sdk["']?\s*(.*)$/.exec(l) || /^\s*["']runta-sdk([^"']*)["']/.exec(l);
      if (!m) continue;
      const spec = (m[1] || "").trim().replace(/["',]/g, "");
      if (spec === "" || /^[~^]|^>=|^>/.test(spec) || spec === "*") {
        col.add("RPG025", file, i + 1, "runta-sdk is declared as " + JSON.stringify(spec || "(no version)") + ", which is not an exact version.");
      }
    }
  }
}

function docCodeSegments(text) {
  // Only fenced code blocks and indented lines in docs are treated as commands.
  const lines = text.split("\n");
  const out = [];
  let inFence = false;
  for (const l of lines) {
    if (/^\s*(?:\`\`\`|~~~)/.test(l)) { inFence = !inFence; out.push(" ".repeat(l.length)); continue; }
    out.push(inFence ? l : " ".repeat(l.length));
  }
  return out.join("\n");
}

export function scanPath(target, options = {}) {
  if (options === null || typeof options !== "object") options = {};
  const t0 = nowMs();
  const failOn = typeof options.failOn === "string" && Object.hasOwn(SEV_RANK, options.failOn) ? options.failOn : "warning";
  const skipped = [];
  const col = new Collector();
  const root = readRoot(target, skipped);
  if (root.error) {
    return {
      tool: "runta-policy-gate",
      version: VERSION,
      target: String(target),
      error: root.error,
      findings: [],
      skipped: [],
      summary: { files_scanned: 0, error: 0, warning: 0, info: 0 },
      complete: false,
      fail_on: failOn,
      exit_code: 2,
      elapsed_ms: nowMs() - t0,
    };
  }
  const state = { mentionsRunta: false, createsRuntime: [], hasCheckpoint: false, hasAllowlist: false, createWithEgress: false, execNoTimeout: [], egressSeen: false, allowlistFound: false };
  let scanned = 0;
  let tomlParseFailed = false;
  for (const file of root.files) {
    const base = path.posix.basename(file.rel).toLowerCase();
    let kind = classify(file.rel);
    if (kind === null) {
      if (root.kind === "file") kind = "text";
      else continue;
    }
    const text = readText(file, skipped);
    if (text === null) continue;
    scanned++;
    const starts = lineIndex(text);
    const before = col.findings.length;

    if (kind === "json" || kind === "manifest") {
      if (kind === "manifest") checkManifest(text, file.rel, col, starts, base);
      const parsed = parseJson(text);
      const looksConfig = /runta|mcpServers|egress|allowed_hosts|allowedHosts/i.test(text);
      if (!parsed.ok && text.trim() === "") {
        /* empty file: nothing to check */
      } else if (!parsed.ok) {
        if (looksConfig || kind === "json") {
          col.add("RPG090", file.rel, 1, "This file could not be parsed (" + parsed.reason + "), so structured checks on it were skipped.");
        }
      } else if (parsed.value && typeof parsed.value === "object") {
        state.isRuntaConfig = /runta/i.test(file.rel);
        walkStructured(parsed.value, file.rel, col, 0, state, null, 1);
      }
      checkTokens(text, file.rel, col, starts, kind);
      if (/@runta\/|from\s+runta|import\s+runta|\brunta\s+(?:run|egress)\b/.test(text)) state.mentionsRunta = true;
    } else if (kind === "yaml") {
      if (nestingTooDeep(text)) {
        col.add("RPG090", file.rel, 1, "This YAML file nests deeper than " + MAX_NESTING + " levels, so structured checks on it were skipped.");
      } else {
        let docs;
        try {
          docs = parseYamlDocs(text);
        } catch {
          docs = null;
        }
        if (docs === null) col.add("RPG090", file.rel, 1, "This YAML file could not be parsed, so structured checks on it were skipped.");
        else {
          const schemaFile = /^openapi\s*:/m.test(text) || /^swagger\s*:/m.test(text);
          state.isRuntaConfig = false;
          state.schemaFile = schemaFile;
          for (const d of docs) walkStructured(d, file.rel, col, 0, state, null, 1);
          state.schemaFile = false;
        }
      }
      checkShell(text, file.rel, col, starts, state, kind);
      checkTokens(text, file.rel, col, starts, kind);
    } else if (kind === "toml") {
      const isRuntaConfig = /runta/i.test(file.rel) || /runta/i.test(text);
      let doc;
      try {
        doc = parseToml(text);
      } catch {
        doc = null;
        // RPG-09: never swallow a TOML parse failure. Warn, and mark the scan incomplete
        // so the run cannot exit 0 even when --fail-on error ignores the warning.
        tomlParseFailed = true;
        col.add("RPG090", file.rel, 1, "This TOML file could not be parsed, so structured checks on it were skipped.");
      }
      state.isRuntaConfig = isRuntaConfig;
      if (doc) walkStructured(doc, file.rel, col, 0, state, null, 1);
      checkManifest(text, file.rel, col, starts, base);
      checkTokens(text, file.rel, col, starts, kind);
    } else if (kind === "code") {
      checkCode(text, file.rel, col, starts, state, kind);
      checkTokens(text, file.rel, col, starts, kind);
    } else if (kind === "shell") {
      checkShell(text, file.rel, col, starts, state, kind);
      checkCode(text, file.rel, col, starts, state, kind);
      checkTokens(text, file.rel, col, starts, kind);
    } else if (kind === "doc") {
      const seg = docCodeSegments(text);
      checkShell(seg, file.rel, col, starts, state, "doc");
      checkCode(seg, file.rel, col, starts, state, "doc");
      checkTokens(text, file.rel, col, starts, "doc");
    } else {
      checkShell(text, file.rel, col, starts, state, kind);
      checkTokens(text, file.rel, col, starts, kind);
      if (base.startsWith(".env")) {
        const lines = text.split("\n");
        for (let i = 0; i < lines.length; i++) {
          const m = /^\s*(?:export\s+)?RUNTA_TOKEN\s*=\s*(["']?)([^"'\s]*)\1/.exec(lines[i]);
          if (m && !isPlaceholder(m[2]) && !/^\$/.test(m[2])) col.add("RPG010", file.rel, i + 1, "RUNTA_TOKEN is stored in an env file. Keep env files out of source control. The value is not shown.");
        }
      }
    }
    for (let i = before; i < col.findings.length; i++) {
      if (col.findings[i].id === "RPG001") state.egressSeen = true;
      if (["RPG002", "RPG003", "RPG004"].includes(col.findings[i].id)) state.hasAllowlist = true;
    }
  }

  if (state.createsRuntime.length && !state.egressSeen && !state.hasAllowlist && !state.allowlistFound && !state.createWithEgress) {
    col.add("RPG001", state.createsRuntime[0], 1, "This project creates Runta runtimes but no egress allowlist was found. A new runtime starts with the default open denylist policy.");
  }
  if (state.createsRuntime.length && !state.hasCheckpoint) {
    col.add("RPG020", state.createsRuntime[0], 1, "This project creates Runta runtimes but never creates a checkpoint, so there is no saved state to restore after a bad change.");
  }
  for (const e of state.execNoTimeout) {
    col.add("RPG023", e.file, e.line, "This runtime command does not set a timeout. The SDK leaves the command time limit unset by default.");
  }
  for (const s of skipped) col.add("RPG091", s.path, 1, "Skipped: " + s.reason + ".");

  const seenRuleLine = new Set();
  col.findings = col.findings.filter((f) => {
    if (f.id !== "RPG001") return true;
    const k = f.path + "|" + f.line;
    if (seenRuleLine.has(k)) return false;
    seenRuleLine.add(k);
    return true;
  });
  const order = { error: 0, warning: 1, info: 2 };
  col.findings.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : a.line - b.line || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)));
  void order;
  // RPG-02: a scannable file skipped for size or a NUL byte means the scan did not see everything.
  const incomplete = tomlParseFailed || col.truncated || skipped.some((s) => /^(?:directory depth over|file count limit|unreadable|file larger than|binary file)/.test(s.reason));
  const summary = { files_scanned: scanned, error: 0, warning: 0, info: 0 };
  for (const f of col.findings) summary[f.severity]++;
  for (const sev of ["error", "warning", "info"]) summary[sev] += col.overflow[sev];
  const threshold = Object.hasOwn(SEV_RANK, failOn) ? SEV_RANK[failOn] : 2;
  let failing = col.findings.filter((f) => SEV_RANK[f.severity] >= threshold).length;
  for (const sev of ["error", "warning", "info"]) if (SEV_RANK[sev] >= threshold) failing += col.overflow[sev];
  return {
    tool: "runta-policy-gate",
    version: VERSION,
    target: String(target),
    findings: col.findings,
    skipped,
    summary,
    findings_truncated: col.truncated,
    complete: !incomplete,
    fail_on: failOn,
    failing_findings: failing,
    exit_code: failing > 0 ? 1 : incomplete ? 2 : 0,
    elapsed_ms: nowMs() - t0,
  };
}

export function clean(value) {
  return String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, (c) => "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
}

export function formatHuman(report) {
  const lines = [];
  lines.push("runta-policy-gate " + report.version);
  if (report.error) {
    lines.push("error: " + clean(report.error));
    lines.push("elapsed: " + report.elapsed_ms + " ms");
    return lines.join("\n") + "\n";
  }
  lines.push("target: " + clean(report.target));
    if (report.complete === false) lines.push("complete: false (the scan did not read every file, so exit code 2 is used unless a finding fails the run)");
  if (report.findings.length === 0) lines.push("No findings.");
  for (const f of report.findings) {
    lines.push(clean(f.severity.toUpperCase() + " " + f.id + " " + f.path + ":" + f.line + " " + f.title + ". " + f.message));
  }
  const s = report.summary;
  lines.push("files scanned: " + s.files_scanned + ", errors: " + s.error + ", warnings: " + s.warning + ", notes: " + s.info + ", fail on: " + report.fail_on);
  lines.push("elapsed: " + report.elapsed_ms + " ms");
  return lines.join("\n") + "\n";
}
