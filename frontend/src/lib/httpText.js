/* Pure helpers for the Repeater: raw HTTP request text <-> structured request,
   {{variable}} substitution, cURL export, JSON tokenizing. No React, no DOM. */

export const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"];

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/* ── building a request from an imported endpoint ─────────────────────── */

export function exampleOf(p) {
  const schema = (p && p.schema) || {};
  let v = p ? p.example : undefined;
  if (v === undefined || v === null || v === "") v = schema.example;
  if (v === undefined || v === null || v === "") v = p && p.default !== undefined ? p.default : schema.default;
  if ((v === undefined || v === null || v === "") && Array.isArray(schema.enum) && schema.enum.length) v = schema.enum[0];
  return v === undefined || v === null ? "" : String(v);
}

function sampleForSchema(prop) {
  const t = (prop && prop.type) || "string";
  if (t === "integer") return 1;
  if (t === "number") return 1.0;
  if (t === "boolean") return false;
  if (t === "array") return [];
  if (t === "object") return {};
  return "test";
}

/* Same rules as the scanner (backend ScanModule.build_sample_body):
   Postman imports store a flat example dict, OpenAPI imports a JSON-Schema-like dict. */
export function sampleBody(schema) {
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) return null;
  if (schema.properties && typeof schema.properties === "object") {
    const out = {};
    Object.entries(schema.properties).forEach(([k, v]) => { out[k] = sampleForSchema(v); });
    return Object.keys(out).length ? out : null;
  }
  return Object.keys(schema).length ? schema : null;
}

const ALWAYS_SKIP_HEADERS = new Set(["host", "content-length", "postman-token", "user-agent", "accept-encoding", "connection"]);

// Keep {{variables}} readable inside query strings.
const encodeValue = (v) => encodeURIComponent(v).replace(/%7B%7B/gi, "{{").replace(/%7D%7D/gi, "}}");

export function buildRawFromEndpoint(ep, { skipAuthHeaders = false } = {}) {
  const params = Array.isArray(ep.parameters) ? ep.parameters : [];
  let path = ep.path || "/";
  if (!path.startsWith("/")) path = "/" + path;

  params.filter((p) => p && p.in === "path" && p.name).forEach((p) => {
    const v = exampleOf(p);
    if (v !== "") path = path.split(`{${p.name}}`).join(v);
  });

  const query = params
    .filter((p) => p && p.in === "query" && p.name)
    .map((p) => [p.name, exampleOf(p), !!p.required])
    .filter(([, v, required]) => v !== "" || required)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeValue(v)}`);
  const qs = query.length ? (path.includes("?") ? "&" : "?") + query.join("&") : "";

  const headers = [];
  const seen = new Set();
  const addHeader = (name, value) => {
    const key = name.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    headers.push(`${name}: ${value}`);
  };
  params.filter((p) => p && p.in === "header" && p.name).forEach((p) => {
    const key = p.name.toLowerCase();
    if (ALWAYS_SKIP_HEADERS.has(key)) return;
    if (skipAuthHeaders && (key === "authorization" || key === "cookie")) return;
    addHeader(p.name, exampleOf(p));
  });

  const bodyObj = sampleBody(ep.request_body_schema);
  const body = bodyObj ? JSON.stringify(bodyObj, null, 2) : "";
  if (body) addHeader("Content-Type", "application/json");
  addHeader("Accept", "*/*");

  const method = (ep.method || "GET").toUpperCase();
  return `${method} ${path}${qs} HTTP/1.1\n${headers.join("\n")}\n\n${body}`;
}

/* ── raw text -> structured request ───────────────────────────────────── */

export function parseRawRequest(text, baseUrl) {
  const norm = String(text || "").replace(/\r\n?/g, "\n").replace(/^\s*\n/, "");
  if (!norm.trim()) return { ok: false, error: "The request is empty." };

  const sep = /\n[ \t]*\n/.exec(norm);
  const head = sep ? norm.slice(0, sep.index) : norm;
  const body = sep ? norm.slice(sep.index + sep[0].length) : "";

  const lines = head.split("\n");
  const m = /^([A-Za-z]+)\s+(\S.*?)(?:\s+HTTP\/\d(?:\.\d)?)?\s*$/.exec(lines[0].trim());
  if (!m) return { ok: false, error: "The first line must look like:  GET /path HTTP/1.1" };

  const method = m[1].toUpperCase();
  if (!METHODS.includes(method)) return { ok: false, error: `Unsupported method "${m[1]}". Use one of: ${METHODS.join(", ")}.` };

  const target = m[2].trim();
  let url;
  if (/^https?:\/\//i.test(target)) {
    url = target;
  } else {
    const base = String(baseUrl || "").trim().replace(/\/+$/, "");
    if (!/^https?:\/\/[^\s/]+/i.test(base)) {
      return { ok: false, error: "Set the Target URL above (e.g. http://host:port), or put a full http(s):// URL in the request line." };
    }
    url = base + (target.startsWith("/") ? target : "/" + target);
  }

  const headers = {};
  const warnings = [];
  lines.slice(1).forEach((line) => {
    if (!line.trim()) return;
    const i = line.indexOf(":");
    if (i <= 0) { warnings.push(`Ignored malformed header line: "${line.trim()}"`); return; }
    const name = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (name.toLowerCase() === "content-length") return;          // computed automatically
    Object.keys(headers).forEach((k) => { if (k.toLowerCase() === name.toLowerCase()) delete headers[k]; });
    headers[name] = value;
  });

  return { ok: true, method, url, headers, body, warnings };
}

/* ── reconstruct raw text from a stored history row ───────────────────── */

export function buildRawFromHistory(h, baseUrl) {
  const base = String(baseUrl || "").trim().replace(/\/+$/, "");
  let target = h.url;
  if (base && h.url.toLowerCase().startsWith(base.toLowerCase())) target = h.url.slice(base.length) || "/";
  if (target && !/^https?:\/\//i.test(target) && !target.startsWith("/")) target = "/" + target;
  const headers = Object.entries(h.request_headers || {}).map(([k, v]) => `${k}: ${v}`);
  return `${h.method} ${target} HTTP/1.1\n${headers.join("\n")}\n\n${h.request_body || ""}`;
}

/* ── {{variables}} ────────────────────────────────────────────────────── */

export function applyVariables(text, vars) {
  const v = vars || {};
  const defined = (k) => hasOwn(v, k) && v[k] !== "" && v[k] !== undefined && v[k] !== null;
  return String(text || "")
    .replace(/\{\{\s*([\w.\-]+)\s*\}\}/g, (m, k) => (defined(k) ? String(v[k]) : m))
    .replace(/\{([A-Za-z_][\w.\-]*)\}/g, (m, k) => (defined(k) ? String(v[k]) : m));
}

export function findUnresolved(text) {
  const t = String(text || "");
  const out = new Set();
  let m;
  const dbl = /\{\{\s*([\w.\-]+)\s*\}\}/g;
  while ((m = dbl.exec(t))) out.add(m[1]);
  const firstLine = t.split("\n")[0] || "";
  const sgl = /\{([A-Za-z_][\w.\-]*)\}/g;                // OpenAPI-style {id} placeholders in the URL
  while ((m = sgl.exec(firstLine))) out.add(m[1]);
  return [...out];
}

export function detectVariables(endpoints) {
  const out = new Set();
  (endpoints || []).forEach((ep) => {
    const blob = JSON.stringify([ep.path, ep.parameters, ep.request_body_schema]);
    let m;
    const dbl = /\{\{\s*([\w.\-]+)\s*\}\}/g;
    while ((m = dbl.exec(blob))) out.add(m[1]);
    const sgl = /\{([A-Za-z_][\w.\-]*)\}/g;
    while ((m = sgl.exec(ep.path || ""))) out.add(m[1]);
  });
  return [...out].sort();
}

/* ── export / display helpers ─────────────────────────────────────────── */

// cURL for a form-data request: file fields reference just the file's own name (valid curl
// syntax if that exact file is in the current directory - the closest a copyable command can
// get without embedding the file's bytes inline).
export function toCurlFormData({ method, url, formFields }) {
  const q = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  const parts = ["curl", "-k", "-i", "-X", method, q(url)];
  (formFields || []).forEach((row) => {
    if (!row.key.trim()) return;
    if (row.type === "file") parts.push("-F", q(`${row.key}=@${row.file ? row.file.name : "FILENAME"}`));
    else parts.push("-F", q(`${row.key}=${row.value}`));
  });
  return parts.join(" ");
}

export function toCurl(req) {
  const q = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  const parts = ["curl", "-k"];
  if (req.method === "HEAD") parts.push("-I");
  else { parts.push("-i"); parts.push("-X", req.method); }
  parts.push(q(req.url));
  Object.entries(req.headers || {}).forEach(([k, v]) => parts.push("-H", q(`${k}: ${v}`)));
  if (req.body) parts.push("--data-raw", q(req.body));
  return parts.join(" ");
}

export function formatBytes(n) {
  if (n === null || n === undefined || isNaN(n)) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

const JSON_TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

export function tokenizeJson(str) {
  const out = [];
  let last = 0;
  let m;
  JSON_TOKEN.lastIndex = 0;
  while ((m = JSON_TOKEN.exec(str))) {
    if (m.index > last) out.push({ t: "plain", v: str.slice(last, m.index) });
    if (m[1] !== undefined) {
      if (m[2]) { out.push({ t: "key", v: m[1] }); out.push({ t: "plain", v: m[2] }); }
      else out.push({ t: "str", v: m[1] });
    } else if (/^(true|false|null)$/.test(m[0])) out.push({ t: "lit", v: m[0] });
    else out.push({ t: "num", v: m[0] });
    last = JSON_TOKEN.lastIndex;
  }
  if (last < str.length) out.push({ t: "plain", v: str.slice(last) });
  return out;
}

/* Returns re-indented JSON text, or null when the body is not valid JSON.
   The text is re-indented character by character instead of JSON.parse + stringify, so
   numbers and strings are shown exactly as the server sent them (40.0 stays 40.0,
   12345678901234567890 is not rounded) - important when testing IDs for BOLA. */
export function prettyJson(bodyText, contentType) {
  const text = String(bodyText || "");
  const looksJson = /json/i.test(contentType || "") || /^\s*[\[{]/.test(text);
  if (!looksJson || !text) return null;
  try { JSON.parse(text); } catch { return null; }

  let out = "";
  let indent = 0;
  let inStr = false;
  let esc = false;
  const pad = () => "  ".repeat(Math.max(indent, 0));
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; }
    else if (c === "{" || c === "[") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      const close = c === "{" ? "}" : "]";
      if (text[j] === close) { out += c + close; i = j; }          // keep {} and [] compact
      else { indent++; out += c + "\n" + pad(); }
    } else if (c === "}" || c === "]") { indent--; out += "\n" + pad() + c; }
    else if (c === ",") out += ",\n" + pad();
    else if (c === ":") out += ": ";
    else if (/\s/.test(c)) { /* drop original whitespace */ }
    else out += c;
  }
  return out;
}

export function joinUrl(base, path) {
  const p = String(path || "/");
  if (/^https?:\/\//i.test(p)) return p;
  const b = String(base || "").trim().replace(/\/+$/, "");
  return b + (p.startsWith("/") ? p : "/" + p);
}

/* ── form-data (multipart) endpoints ──────────────────────────────────── */

// True when the imported endpoint's body is multipart/form-data with at least one file
// field (see backend scanner/importer.py, which stashes this under a reserved "_meta" key
// since a file field has no plain JSON-value representation).
export function isFormDataEndpoint(ep) {
  const meta = ep && ep.request_body_schema && ep.request_body_schema._meta;
  return !!(meta && meta.mode === "formdata" && Array.isArray(meta.file_fields) && meta.file_fields.length > 0);
}

// Field rows for the Repeater's Form Data editor: file fields first (empty - the person picks
// a real file), then any captured text fields with their example value.
export function formFieldsFromEndpoint(ep) {
  const schema = (ep && ep.request_body_schema) || {};
  const meta = schema._meta || {};
  const fileFields = new Set(meta.file_fields || []);
  const rows = [...fileFields].map((key) => ({ key, type: "file", value: "", file: null }));
  Object.keys(schema).forEach((key) => {
    if (key === "_meta" || fileFields.has(key)) return;
    rows.push({ key, type: "text", value: schema[key] === undefined || schema[key] === null ? "" : String(schema[key]), file: null });
  });
  return rows.length ? rows : [{ key: "file", type: "file", value: "", file: null }];
}

export function headerValue(list, name) {
  const hit = (list || []).find(([k]) => k.toLowerCase() === name.toLowerCase());
  return hit ? hit[1] : "";
}

export function rawResponseText(resp, headersList) {
  const status = `${resp.http_version || "HTTP/1.1"} ${resp.response_status}${resp.reason ? " " + resp.reason : ""}`;
  const hdrs = (headersList || []).map(([k, v]) => `${k}: ${v}`).join("\n");
  return `${status}\n${hdrs}\n\n${resp.response_body || ""}`;
}
