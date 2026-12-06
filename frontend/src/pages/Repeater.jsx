import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import {
  Plus, X, Send, Search, History as HistoryIcon, List, Copy, Trash2, ChevronDown, ChevronRight,
  Braces, RotateCcw, Ban, Terminal, Layers, Upload, FileText, Code,
} from "lucide-react";
import { api } from "../api";
import { Modal } from "../components/Modal.jsx";
import * as H from "../lib/httpText.js";

/* ── constants & small helpers ─────────────────────────────────────────── */
const TABS_KEY = "repeater_tabs_v2";
const TARGET_KEY = "repeater_target";
const DEFAULT_RAW = "GET / HTTP/1.1\nAccept: */*\n\n";
const METHOD_COLOR = { GET: "#10b981", POST: "#3b82f6", PUT: "#f59e0b", PATCH: "#8b5cf6", DELETE: "#ef4444", HEAD: "#94a3b8", OPTIONS: "#94a3b8", TRACE: "#94a3b8" };
const uid = () => Math.random().toString(36).slice(2, 9);

const vkey = (email, tid) => `repeater_vars:${email || "anon"}:${tid || "_"}`;
function readVars(email, tid) { try { return JSON.parse(localStorage.getItem(vkey(email, tid)) || "{}") || {}; } catch { return {}; } }
function writeVars(email, tid, obj) { try { localStorage.setItem(vkey(email, tid), JSON.stringify(obj)); } catch { /* storage full / disabled */ } }

function makeTab(p = {}) {
  const raw = p.raw ?? DEFAULT_RAW;
  return {
    id: uid(), targetId: "", baseUrl: "", useAuth: false, followRedirects: false, note: "", noteTitle: "",
    bodyMode: "raw", formMethod: "POST", formPath: "/", formFields: [],
    ...p, raw, orig: p.orig ?? raw,
    response: p.response ?? null, lastSent: p.lastSent ?? null, error: "", sending: false, view: "pretty", token: null,
  };
}

function loadSaved() {
  try {
    const j = JSON.parse(sessionStorage.getItem(TABS_KEY) || "null");
    if (j && Array.isArray(j.tabs) && j.tabs.length) return j;
  } catch { /* ignore */ }
  return null;
}

function firstLine(raw) {
  const m = /^\s*([A-Za-z]+)\s+(\S+)/.exec(String(raw || ""));
  return m ? { method: m[1].toUpperCase(), path: m[2] } : { method: "", path: "" };
}

function ago(iso) {
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso || "") ? iso : (iso || "") + "Z");
  if (isNaN(d)) return "";
  const mins = Math.max(0, Math.round((Date.now() - d.getTime()) / 60000));
  if (mins < 1) return "now";
  if (mins < 60) return `${mins}m`;
  if (mins < 1440) return `${Math.round(mins / 60)}h`;
  return `${Math.round(mins / 1440)}d`;
}

const statusColor = (c) => (c >= 500 ? "#ef4444" : c >= 400 ? "#f59e0b" : c >= 300 ? "#3b82f6" : "#10b981");

// True when `ep` IS the target's own configured login endpoint (same method + path). Applying the
// target's resolved auth to a request testing the login endpoint itself is a chicken-and-egg mistake:
// before login there is no valid token yet, and worse, it silently triggers ANOTHER real login call
// as a side effect of every single Send - wasteful, and some APIs error out if a stale/foreign
// Authorization header is present on the login route itself. Default it OFF for this one endpoint.
function isTargetsLoginEndpoint(target, ep) {
  const loginUrl = target && target.auth_config && target.auth_config.login_url;
  if (!loginUrl || !ep) return false;
  try {
    const loginPath = new URL(loginUrl).pathname.replace(/\/+$/, "") || "/";
    const epPath = (ep.path || "").split("?")[0].replace(/\/+$/, "") || "/";
    const loginMethod = ((target.auth_config.login_method) || "POST").toUpperCase();
    return epPath === loginPath && (ep.method || "").toUpperCase() === loginMethod;
  } catch (e) { return false; }
}

function MethodChip({ m, small }) {
  const c = METHOD_COLOR[m] || "#94a3b8";
  return (
    <span style={{ display: "inline-block", minWidth: small ? 38 : 46, textAlign: "center", fontSize: small ? 10 : 11, fontWeight: 800, letterSpacing: "0.02em", padding: "1px 6px", borderRadius: 5, color: c, background: `${c}24` }}>{m}</span>
  );
}

function JsonView({ text }) {
  if (text.length > 150000) return <>{text}</>;
  return (
    <>
      {H.tokenizeJson(text).map((tk, i) => (tk.t === "plain" ? <React.Fragment key={i}>{tk.v}</React.Fragment> : <span key={i} className={`json-${tk.t}`}>{tk.v}</span>))}
    </>
  );
}

/* ── response pane ─────────────────────────────────────────────────────── */
/* ── form-data body editor (real files, for upload endpoints) ───────────── */
function FormDataEditor({ tab, updateTab }) {
  function setRow(i, patch) {
    updateTab(tab.id, { formFields: tab.formFields.map((r, j) => (j === i ? { ...r, ...patch } : r)) });
  }
  function addRow() {
    updateTab(tab.id, { formFields: [...tab.formFields, { key: "", type: "text", value: "", file: null }] });
  }
  function removeRow(i) {
    updateTab(tab.id, { formFields: tab.formFields.filter((_, j) => j !== i) });
  }

  return (
    <div style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: "0.75rem 0.9rem" }}>
      <div className="flex items-center gap-2 mb-3">
        <select className="form-select" style={{ width: 110 }} value={tab.formMethod}
                onChange={(e) => updateTab(tab.id, { formMethod: e.target.value })} aria-label="Method">
          {H.METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
        </select>
        <input className="form-input" style={{ flex: 1, fontFamily: "ui-monospace, monospace", fontSize: "0.8rem" }}
               value={tab.formPath} onChange={(e) => updateTab(tab.id, { formPath: e.target.value })}
               placeholder="/api/path" aria-label="Path" />
      </div>

      <div className="space-y-2">
        {tab.formFields.map((row, i) => (
          <div key={i} className="flex items-center gap-2">
            <input className="form-input" style={{ width: "30%", fontFamily: "ui-monospace, monospace", fontSize: "0.78rem" }}
                   placeholder="field name" value={row.key} onChange={(e) => setRow(i, { key: e.target.value })} />
            <select className="form-select" style={{ width: 84, flexShrink: 0 }} value={row.type}
                    onChange={(e) => setRow(i, { type: e.target.value, file: null, value: "" })}>
              <option value="text">Text</option>
              <option value="file">File</option>
            </select>
            {row.type === "file" ? (
              <label className="btn-secondary" style={{ flex: 1, cursor: "pointer", display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                <Upload style={{ width: 13, height: 13, flexShrink: 0 }} />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {row.file ? `${row.file.name} (${H.formatBytes(row.file.size)})` : "Choose file…"}
                </span>
                <input type="file" style={{ display: "none" }} onChange={(e) => setRow(i, { file: e.target.files[0] || null })} />
              </label>
            ) : (
              <input className="form-input" style={{ flex: 1, fontFamily: "ui-monospace, monospace", fontSize: "0.78rem" }}
                     placeholder="value" value={row.value} onChange={(e) => setRow(i, { value: e.target.value })} />
            )}
            <button className="menu-btn" aria-label="Remove field" onClick={() => removeRow(i)}><X style={{ width: 13, height: 13 }} /></button>
          </div>
        ))}
        {tab.formFields.length === 0 && <p className="text-xs" style={{ color: "var(--text-muted)" }}>No fields yet.</p>}
      </div>

      <button className="btn-secondary mt-3" onClick={addRow}><Plus style={{ width: 13, height: 13 }} /> Add field</button>
      <p className="text-xs mt-3" style={{ color: "var(--text-muted)" }}>
        Sent as multipart/form-data with the file's real bytes - this is how to test an upload endpoint's
        size/type limits, or resend a specific file through an endpoint the scanner found.
      </p>
    </div>
  );
}

function ResponsePane({ tab, onView }) {
  const r = tab.response;
  const headersList = useMemo(() => (r ? (r.response_headers_list || Object.entries(r.response_headers || {})) : []), [r]);
  const contentType = r ? H.headerValue(headersList, "content-type") : "";
  const pretty = useMemo(() => (r ? H.prettyJson(r.response_body, contentType) : null), [r, contentType]);
  const isHtml = /html/i.test(contentType);
  const [copied, setCopied] = useState(false);

  const sentText = useMemo(() => {
    if (!r || !tab.lastSent) return "";
    let path = tab.lastSent.url;
    try { const u = new URL(r.sent_url || tab.lastSent.url); path = u.pathname + u.search; } catch { /* keep full url */ }
    const hdrs = (r.sent_headers || Object.entries(tab.lastSent.headers || {})).map(([k, v]) => `${k}: ${v}`).join("\n");
    return `${tab.lastSent.method} ${path} HTTP/1.1\n${hdrs}\n\n${tab.lastSent.body || ""}`;
  }, [r, tab.lastSent]);

  const bodyText = r ? (r.response_body || "") : "";
  const content = useMemo(() => {
    if (!r) return "";
    if (tab.view === "raw") return H.rawResponseText(r, headersList);
    if (tab.view === "sent") return sentText;
    return bodyText;
  }, [r, tab.view, headersList, bodyText, sentText]);

  async function copy() {
    try { await navigator.clipboard.writeText(tab.view === "raw" ? content : tab.view === "sent" ? sentText : (pretty ?? bodyText)); setCopied(true); setTimeout(() => setCopied(false), 1200); }
    catch { /* clipboard unavailable */ }
  }

  const SUBS = [["pretty", "Pretty"], ["raw", "Raw"], ["headers", `Headers${r ? ` (${headersList.length})` : ""}`], ["render", "Render"], ["sent", "Sent request"]];

  return (
    <div className="card rp-pane">
      <div className="flex items-center justify-between gap-2 px-3 py-2" style={{ borderBottom: "1px solid var(--border)" }}>
        <div className="flex items-center gap-1 flex-wrap">
          <span className="text-xs font-bold mr-1" style={{ color: "var(--text-primary)" }}>Response</span>
          {SUBS.map(([k, label]) => (
            <button key={k} className={`rp-sub ${tab.view === k ? "active" : ""}`} onClick={() => onView(k)}
                    disabled={!r || (k === "render" && !isHtml) || (k === "sent" && !tab.lastSent)}
                    title={k === "render" && r && !isHtml ? "Only available for HTML responses" : undefined}>{label}</button>
          ))}
        </div>
        {r && <button className="menu-btn" onClick={copy} title="Copy" aria-label="Copy"><Copy style={{ width: 14, height: 14 }} /></button>}
      </div>

      {r && (
        <div className="flex items-center flex-wrap gap-x-4 gap-y-1 px-3 py-2 text-xs" style={{ borderBottom: "1px solid var(--border)", color: "var(--text-muted)" }}>
          <span style={{ color: statusColor(r.response_status), fontWeight: 800, fontSize: 13 }}>{r.response_status} {r.reason || ""}</span>
          <span>{H.formatBytes(r.response_size ?? bodyText.length)}</span>
          <span>{r.response_time_ms ?? "?"} ms</span>
          {contentType && <span title={contentType} style={{ maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{contentType}</span>}
          {r.redirects?.length > 0 && <span title={r.redirects.join("\n")}>{r.redirects.length} redirect(s) followed</span>}
          {r.response_truncated && <span style={{ color: "var(--warning)" }}>body truncated (first 1,000,000 characters)</span>}
          {r.fromHistory && <span className="chip chip-info">from history</span>}
        </div>
      )}

      {tab.error ? (
        <div className="p-4"><div className="alert-error" style={{ whiteSpace: "pre-wrap" }}>{tab.error}</div></div>
      ) : tab.sending ? (
        <div className="rp-view" style={{ color: "var(--text-muted)" }}>Waiting for response…</div>
      ) : !r ? (
        <div className="rp-view" style={{ color: "var(--text-muted)", fontFamily: "inherit" }}>
          Press <b>Send</b> (or Ctrl + Enter) to see the response here.
        </div>
      ) : tab.view === "headers" ? (
        <div className="rp-view" style={{ whiteSpace: "normal" }}>
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <tbody>
              {headersList.map(([k, v], i) => (
                <tr key={i} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                  <td style={{ padding: "4px 12px 4px 0", fontWeight: 700, color: "var(--accent)", verticalAlign: "top", whiteSpace: "nowrap" }}>{k}</td>
                  <td style={{ padding: "4px 0", wordBreak: "break-all" }}>{v}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : tab.view === "render" ? (
        <iframe title="Rendered response" sandbox="" style={{ flex: 1, minHeight: 0, border: "none", background: "#fff" }}
                srcDoc={`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">${bodyText}`} />
      ) : (
        <pre className="rp-view">
          {tab.view === "pretty" && pretty !== null ? <JsonView text={pretty} /> : content || <span style={{ color: "var(--text-muted)" }}>(empty body)</span>}
        </pre>
      )}
      {copied && <div className="text-xs px-3 py-1" style={{ color: "var(--success)", borderTop: "1px solid var(--border)" }}>Copied</div>}
    </div>
  );
}

/* ── main page ─────────────────────────────────────────────────────────── */
export default function Repeater() {
  const location = useLocation();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [saved] = useState(loadSaved);
  const [me, setMe] = useState(null);
  const [targets, setTargets] = useState([]);
  const [targetsLoaded, setTargetsLoaded] = useState(false);
  const [sideTarget, setSideTarget] = useState(searchParams.get("target") || sessionStorage.getItem(TARGET_KEY) || "");
  const [endpoints, setEndpoints] = useState(null);
  const [sideTab, setSideTab] = useState("endpoints");
  const [filter, setFilter] = useState("");
  const [collapsed, setCollapsed] = useState({});
  const [history, setHistory] = useState([]);

  const [tabs, setTabs] = useState(() => (saved ? saved.tabs.map((t) => makeTab({ ...t })) : [makeTab()]));
  const [activeId, setActiveId] = useState(() => (saved && saved.tabs.some((t) => t.id === saved.activeId) ? saved.activeId : null));
  const [varsOpen, setVarsOpen] = useState(false);
  const [varsVersion, setVarsVersion] = useState(0);
  const [toast, setToast] = useState("");

  const epCache = useRef({});
  const incomingHandled = useRef(false);

  const tab = tabs.find((t) => t.id === activeId) || tabs[0];
  const targetById = useMemo(() => Object.fromEntries(targets.map((t) => [t.id, t])), [targets]);
  const tabTarget = tab ? targetById[tab.targetId] : null;
  const tabHasAuth = !!(tabTarget && tabTarget.auth_config && tabTarget.auth_config.auth_type && tabTarget.auth_config.auth_type !== "none");

  /* initial data */
  useEffect(() => {
    api.me().then(setMe).catch(() => {});
    api.listTargets().then((t) => { setTargets(t); setTargetsLoaded(true); }).catch(() => setTargetsLoaded(true));
  }, []);

  useEffect(() => { if (!activeId && tabs[0]) setActiveId(tabs[0].id); }, [activeId, tabs]);

  /* default sidebar target once targets are known */
  useEffect(() => {
    if (!targetsLoaded) return;
    if (!sideTarget || !targets.some((t) => t.id === sideTarget)) setSideTarget(targets[0]?.id || "");
  }, [targetsLoaded, targets]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { if (sideTarget) sessionStorage.setItem(TARGET_KEY, sideTarget); }, [sideTarget]);

  /* an untouched blank tab follows the sidebar target, so typing a path "just works" */
  useEffect(() => {
    if (!targetsLoaded || !sideTarget || !targetById[sideTarget]) return;
    const t = targetById[sideTarget];
    const hasAuth = !!(t.auth_config?.auth_type && t.auth_config.auth_type !== "none");
    setTabs((ts) => ts.map((x) => (x.raw === DEFAULT_RAW && !x.targetId && !x.baseUrl && !x.response ? { ...x, targetId: t.id, baseUrl: t.base_url, useAuth: hasAuth } : x)));
  }, [targetsLoaded, sideTarget, targetById]);

  /* endpoints of the sidebar target (auto-fetched - no manual refresh needed after an import) */
  const loadEndpoints = useCallback(async (tid, force = false) => {
    if (!tid) { setEndpoints([]); return []; }
    if (!force && epCache.current[tid]) { setEndpoints(epCache.current[tid]); return epCache.current[tid]; }
    setEndpoints(null);
    try {
      const list = await api.listEndpoints(tid);
      epCache.current[tid] = list;
      setEndpoints(list);
      return list;
    } catch { setEndpoints([]); return []; }
  }, []);
  useEffect(() => { loadEndpoints(sideTarget, true); }, [sideTarget, loadEndpoints]);

  const loadHistory = useCallback(async () => {
    try { setHistory(await api.manualHistory(sideTarget || undefined)); } catch { /* ignore */ }
  }, [sideTarget]);
  useEffect(() => { if (sideTab === "history") loadHistory(); }, [sideTab, loadHistory]);

  /* persist tabs for this browser session (responses are not stored) */
  useEffect(() => {
    const t = setTimeout(() => {
      try {
        sessionStorage.setItem(TABS_KEY, JSON.stringify({
          activeId,
          tabs: tabs.map(({ id, targetId, baseUrl, raw, orig, useAuth, followRedirects, note, noteTitle, bodyMode, formMethod, formPath, formFields }) => ({
            id, targetId, baseUrl, raw, orig, useAuth, followRedirects, note, noteTitle, bodyMode, formMethod, formPath,
            // File objects can't survive a reload (and shouldn't - re-picking a file after
            // navigating away is the normal, expected browser behavior) - keep the field
            // structure and any text values, drop just the file itself.
            formFields: (formFields || []).map((r) => (r.type === "file" ? { ...r, file: null } : r)),
          })),
        }));
      } catch { /* quota */ }
    }, 300);
    return () => clearTimeout(t);
  }, [tabs, activeId]);

  /* tab helpers */
  const updateTab = useCallback((id, patch) => setTabs((ts) => ts.map((t) => (t.id === id ? { ...t, ...patch } : t))), []);

  // Manually switching a "Raw" tab into "Form Data" mode: carry over the method/path from the
  // raw text being edited (rather than resetting to GET /), and start with one empty file row
  // if nothing's there yet - so switching mid-edit doesn't throw away what was typed.
  function switchToFormData(t) {
    const fl = firstLine(t.raw);
    updateTab(t.id, {
      bodyMode: "formdata",
      formMethod: fl.method || t.formMethod || "POST",
      formPath: fl.path || t.formPath || "/",
      formFields: t.formFields.length ? t.formFields : [{ key: "file", type: "file", value: "", file: null }],
    });
  }

  const tabsRef = useRef(tabs);
  const activeRef = useRef(activeId);
  tabsRef.current = tabs;
  activeRef.current = activeId;

  const openTab = useCallback((props) => {
    const nt = makeTab(props);
    const cur = tabsRef.current.find((t) => t.id === activeRef.current);
    // re-use an untouched blank tab instead of piling up empty ones
    if (cur && cur.raw === DEFAULT_RAW && !cur.response && !cur.note) {
      nt.id = cur.id;
      setTabs((ts) => ts.map((t) => (t.id === cur.id ? nt : t)));
      setActiveId(cur.id);
    } else {
      setTabs((ts) => [...ts, nt]);
      setActiveId(nt.id);
    }
  }, []);

  function newBlankTab() {
    const target = targetById[sideTarget];
    const nt = makeTab({ targetId: target?.id || "", baseUrl: target?.base_url || "", useAuth: !!(target?.auth_config?.auth_type && target.auth_config.auth_type !== "none") });
    setTabs((ts) => [...ts, nt]);
    setActiveId(nt.id);
  }

  function closeTab(id) {
    setTabs((ts) => {
      if (ts.length === 1) { const nt = makeTab(); setActiveId(nt.id); return [nt]; }
      const idx = ts.findIndex((t) => t.id === id);
      const rest = ts.filter((t) => t.id !== id);
      if (id === activeId) setActiveId(rest[Math.min(idx, rest.length - 1)].id);
      return rest;
    });
  }

  function duplicateTab() {
    if (!tab) return;
    const nt = makeTab({
      targetId: tab.targetId, baseUrl: tab.baseUrl, raw: tab.raw, orig: tab.orig, useAuth: tab.useAuth,
      followRedirects: tab.followRedirects, note: tab.note, noteTitle: tab.noteTitle,
      bodyMode: tab.bodyMode, formMethod: tab.formMethod, formPath: tab.formPath,
      formFields: tab.formFields.map((r) => ({ ...r })),   // File objects copy by reference, which is fine (same picked file)
    });
    setTabs((ts) => { const i = ts.findIndex((t) => t.id === tab.id); return [...ts.slice(0, i + 1), nt, ...ts.slice(i + 1)]; });
    setActiveId(nt.id);
  }

  /* opening things in the Repeater */
  function openEndpoint(ep) {
    const target = targetById[sideTarget];
    const hasAuth = !!(target?.auth_config?.auth_type && target.auth_config.auth_type !== "none");
    const isLogin = isTargetsLoginEndpoint(target, ep);
    const isUpload = H.isFormDataEndpoint(ep);
    openTab({
      targetId: sideTarget, baseUrl: target?.base_url || "", useAuth: hasAuth && !isLogin,
      raw: H.buildRawFromEndpoint(ep, { skipAuthHeaders: hasAuth }),
      bodyMode: isUpload ? "formdata" : "raw",
      formMethod: ep.method?.toUpperCase() || "POST",
      formPath: ep.path || "/",
      formFields: isUpload ? H.formFieldsFromEndpoint(ep) : [],
      note: isLogin ? "This is the target's own configured login endpoint - \"Use target's authentication\" was left off so testing it doesn't trigger another login as a side effect." : "",
      noteTitle: isLogin ? "Login endpoint" : "",
    });
  }

  function openHistory(h) {
    const target = targetById[h.target_id];
    const hdrList = Object.entries(h.response_headers || {});
    openTab({
      targetId: h.target_id || "", baseUrl: target?.base_url || "",
      useAuth: !!(target && target.auth_config?.auth_type && target.auth_config.auth_type !== "none"),
      raw: H.buildRawFromHistory(h, target?.base_url || ""),
      lastSent: { method: h.method, url: h.url, headers: h.request_headers || {}, body: h.request_body || "" },
      response: {
        response_status: h.response_status, reason: "", http_version: "HTTP/1.1", response_headers: h.response_headers,
        response_headers_list: hdrList, response_body: h.response_body || "", response_time_ms: h.response_time_ms,
        response_size: (h.response_body || "").length, sent_url: h.url, sent_headers: Object.entries(h.request_headers || {}),
        redirects: [], fromHistory: true,
      },
    });
  }

  /* "Send to Repeater" from the Findings page */
  useEffect(() => {
    const inc = location.state && location.state.repeaterFrom;
    if (!inc || incomingHandled.current || !targetsLoaded) return;
    incomingHandled.current = true;
    (async () => {
      const target = targetById[inc.targetId];
      const list = inc.targetId ? (epCache.current[inc.targetId] || await api.listEndpoints(inc.targetId).catch(() => [])) : [];
      if (inc.targetId) epCache.current[inc.targetId] = list;
      const hasAuth = !!(target?.auth_config?.auth_type && target.auth_config.auth_type !== "none");
      const ep = list.find((e) => e.method.toUpperCase() === String(inc.method).toUpperCase() && e.path === inc.path);
      const raw = ep ? H.buildRawFromEndpoint(ep, { skipAuthHeaders: hasAuth }) : `${String(inc.method || "GET").toUpperCase()} ${inc.path || "/"} HTTP/1.1\nAccept: */*\n\n`;
      if (inc.targetId) setSideTarget(inc.targetId);
      openTab({ targetId: inc.targetId || "", baseUrl: target?.base_url || "", useAuth: hasAuth, raw, note: inc.evidence || "", noteTitle: inc.title || "" });
      navigate(location.pathname, { replace: true, state: null });   // don't re-open on refresh
    })();
  }, [location.state, targetsLoaded]); // eslint-disable-line react-hooks/exhaustive-deps

  /* variables */
  const activeVars = useMemo(() => readVars(me?.email, tab?.targetId), [me, tab?.targetId, varsVersion]); // eslint-disable-line react-hooks/exhaustive-deps
  const unresolved = useMemo(() => (tab ? H.findUnresolved(H.applyVariables(tab.raw, activeVars)) : []), [tab, activeVars]);
  const varCount = Object.values(activeVars).filter((v) => v !== "").length;

  /* sending */
  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(",", 2)[1] || "");
      reader.onerror = () => reject(reader.error || new Error("Could not read the file"));
      reader.readAsDataURL(file);
    });
  }

  async function send(id, { refreshAuth = false } = {}) {
    const t = tabs.find((x) => x.id === id);
    if (!t || t.sending) return;
    const vars = readVars(me?.email, t.targetId);

    if (t.bodyMode === "formdata") {
      const missingFile = t.formFields.find((r) => r.type === "file" && r.key.trim() && !r.file);
      if (missingFile) { updateTab(id, { error: `Pick a file for the '${missingFile.key}' field, or remove the row.`, response: null }); return; }
      const url = H.applyVariables(H.joinUrl(H.applyVariables(t.baseUrl, vars), t.formPath), vars);
      const method = (t.formMethod || "POST").toUpperCase();
      const formFieldsOut = {};
      const filesOut = [];
      try {
        for (const row of t.formFields) {
          const key = row.key.trim();
          if (!key) continue;
          if (row.type === "file") {
            if (!row.file) continue;
            filesOut.push({ field: key, filename: row.file.name, content_type: row.file.type || "application/octet-stream", content_base64: await fileToBase64(row.file) });
          } else {
            formFieldsOut[key] = H.applyVariables(row.value, vars);
          }
        }
      } catch (err) {
        updateTab(id, { error: err.message || "Could not read the selected file", response: null });
        return;
      }
      const token = uid();
      updateTab(id, { sending: true, error: "", token });
      try {
        const res = await api.sendManual({
          target_id: t.targetId || null, method, url, headers: {}, body_mode: "formdata",
          form_fields: formFieldsOut, files: filesOut,
          use_target_auth: !!(t.useAuth && t.targetId), follow_redirects: !!t.followRedirects, refresh_auth: refreshAuth,
        });
        setTabs((ts) => ts.map((x) => (x.id === id && x.token === token ? {
          ...x, sending: false, error: "", response: res, token: null,
          view: x.view === "render" && !/html/i.test(H.headerValue(res.response_headers_list || [], "content-type")) ? "pretty" : x.view,
          lastSent: { method, url, headers: {}, body: `[multipart/form-data] ${filesOut.map((f) => f.filename).join(", ")}` },
        } : x)));
        if (sideTab === "history") loadHistory();
      } catch (err) {
        setTabs((ts) => ts.map((x) => (x.id === id && x.token === token ? { ...x, sending: false, token: null, response: null, error: err.message || "Request failed" } : x)));
      }
      return;
    }

    const parsed = H.parseRawRequest(H.applyVariables(t.raw, vars), H.applyVariables(t.baseUrl, vars));
    if (!parsed.ok) { updateTab(id, { error: parsed.error, response: null }); return; }
    const token = uid();
    updateTab(id, { sending: true, error: "", token });
    try {
      const res = await api.sendManual({
        target_id: t.targetId || null, method: parsed.method, url: parsed.url, headers: parsed.headers, body: parsed.body,
        use_target_auth: !!(t.useAuth && t.targetId), follow_redirects: !!t.followRedirects, refresh_auth: refreshAuth,
      });
      setTabs((ts) => ts.map((x) => (x.id === id && x.token === token ? {
        ...x, sending: false, error: "", response: res, token: null,
        view: x.view === "render" && !/html/i.test(H.headerValue(res.response_headers_list || [], "content-type")) ? "pretty" : x.view,
        lastSent: { method: parsed.method, url: parsed.url, headers: parsed.headers, body: parsed.body },
      } : x)));
      if (sideTab === "history") loadHistory();
    } catch (err) {
      setTabs((ts) => ts.map((x) => (x.id === id && x.token === token ? { ...x, sending: false, token: null, response: null, error: err.message || "Request failed" } : x)));
    }
  }

  function cancel(id) { updateTab(id, { sending: false, token: null }); }

  async function copyCurl() {
    if (!tab) return;
    const vars = readVars(me?.email, tab.targetId);
    let text;
    if (tab.bodyMode === "formdata") {
      const url = H.applyVariables(H.joinUrl(H.applyVariables(tab.baseUrl, vars), tab.formPath), vars);
      text = H.toCurlFormData({ method: (tab.formMethod || "POST").toUpperCase(), url, formFields: tab.formFields });
    } else {
      const parsed = H.parseRawRequest(H.applyVariables(tab.raw, vars), H.applyVariables(tab.baseUrl, vars));
      if (!parsed.ok) { setToast(parsed.error); setTimeout(() => setToast(""), 2500); return; }
      text = H.toCurl(parsed);
    }
    try { await navigator.clipboard.writeText(text); setToast("cURL command copied"); }
    catch { setToast("Clipboard is not available in this browser"); }
    setTimeout(() => setToast(""), 2000);
  }

  function onTargetChange(tid) {
    const t = targetById[tid];
    updateTab(tab.id, { targetId: tid, baseUrl: t ? t.base_url : tab.baseUrl, useAuth: !!(t?.auth_config?.auth_type && t.auth_config.auth_type !== "none") });
  }

  /* sidebar data */
  const groups = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const map = new Map();
    (endpoints || []).filter((e) => !q || `${e.method} ${e.path} ${e.summary || ""}`.toLowerCase().includes(q)).forEach((e) => {
      const seg = (e.path || "/").split("/").filter(Boolean)[0];
      const key = seg ? `/${seg}` : "/";
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(e);
    });
    return [...map.entries()];
  }, [endpoints, filter]);

  /* ── render ──────────────────────────────────────────────────────────── */
  if (!tab) return null;
  const tl = (t) => (t.bodyMode === "formdata" ? { method: (t.formMethod || "POST").toUpperCase(), path: t.formPath || "/" } : firstLine(t.raw));

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Repeater</h1>
          <p className="page-subtitle">Pick an endpoint from a target's imported collection, edit the raw request, send it and inspect the response.</p>
        </div>
      </div>

      <div className="rp-layout">
        {/* ── sidebar ── */}
        <aside className="card rp-side">
          <div className="p-3" style={{ borderBottom: "1px solid var(--border)" }}>
            <label className="form-label" style={{ marginBottom: 4 }}>Target</label>
            <select className="form-select" value={sideTarget} onChange={(e) => setSideTarget(e.target.value)}>
              {targets.length === 0 && <option value="">No targets yet</option>}
              {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
            <div className="flex gap-1 mt-3">
              <button className={`rp-sub ${sideTab === "endpoints" ? "active" : ""}`} style={{ flex: 1 }} onClick={() => setSideTab("endpoints")}><List style={{ width: 12, height: 12, display: "inline", marginRight: 4 }} />Endpoints{endpoints ? ` (${endpoints.length})` : ""}</button>
              <button className={`rp-sub ${sideTab === "history" ? "active" : ""}`} style={{ flex: 1 }} onClick={() => setSideTab("history")}><HistoryIcon style={{ width: 12, height: 12, display: "inline", marginRight: 4 }} />History</button>
            </div>
          </div>

          {sideTab === "endpoints" ? (
            <>
              <div className="p-3 pb-2" style={{ position: "relative" }}>
                <Search style={{ position: "absolute", left: 22, top: 22, width: 13, height: 13, color: "var(--text-muted)" }} />
                <input className="form-input" style={{ paddingLeft: 30, fontSize: "0.8rem", padding: "0.4rem 0.6rem 0.4rem 1.9rem" }} placeholder="Filter endpoints…" value={filter} onChange={(e) => setFilter(e.target.value)} />
              </div>
              <div style={{ flex: 1, overflowY: "auto", padding: "0 .5rem .75rem" }}>
                {endpoints === null && <p className="text-xs p-3" style={{ color: "var(--text-muted)" }}>Loading endpoints…</p>}
                {endpoints && endpoints.length === 0 && (
                  <div className="p-3 text-xs" style={{ color: "var(--text-muted)" }}>
                    {sideTarget ? "No endpoints imported for this target yet." : "Add a target first."}
                    {sideTarget && <> <button className="underline" style={{ color: "var(--accent)", background: "none", border: "none", cursor: "pointer" }} onClick={() => navigate(`/targets/${sideTarget}#import`)}>Import a Postman / OpenAPI file</button>, then come back — endpoints show up here automatically.</>}
                  </div>
                )}
                {endpoints && endpoints.length > 0 && groups.length === 0 && <p className="text-xs p-3" style={{ color: "var(--text-muted)" }}>No endpoints match “{filter}”.</p>}
                {groups.map(([key, list]) => {
                  const closed = !!collapsed[key] && !filter;
                  return (
                    <div key={key} className="mb-1">
                      <button className="rp-ep" style={{ fontWeight: 700, fontSize: 11, color: "var(--text-muted)" }} onClick={() => setCollapsed((c) => ({ ...c, [key]: !c[key] }))}>
                        {closed ? <ChevronRight style={{ width: 13, height: 13 }} /> : <ChevronDown style={{ width: 13, height: 13 }} />}
                        <span style={{ fontFamily: "ui-monospace, monospace" }}>{key}</span>
                        <span style={{ marginLeft: "auto" }}>{list.length}</span>
                      </button>
                      {!closed && list.map((e) => (
                        <button key={e.id} className="rp-ep" onClick={() => openEndpoint(e)} title={`${e.method} ${e.path}${e.summary ? `\n${e.summary}` : ""}`}>
                          <MethodChip m={e.method.toUpperCase()} small />
                          <span style={{ fontSize: 12, color: "var(--text-primary)", fontFamily: "ui-monospace, monospace", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.path}</span>
                        </button>
                      ))}
                    </div>
                  );
                })}
              </div>
            </>
          ) : (
            <>
              <div className="flex items-center justify-between px-3 py-2 text-xs" style={{ color: "var(--text-muted)" }}>
                <span>{history.length} request(s)</span>
                {history.length > 0 && (
                  <button className="underline" style={{ color: "var(--danger)", background: "none", border: "none", cursor: "pointer" }}
                          onClick={async () => { if (window.confirm(`Delete ${sideTarget ? "this target's" : "all"} Repeater history? This is shared with other users.`)) { await api.clearManualHistory(sideTarget || undefined).catch(() => {}); loadHistory(); } }}>Clear</button>
                )}
              </div>
              <div style={{ flex: 1, overflowY: "auto", padding: "0 .5rem .75rem" }}>
                {history.length === 0 && <p className="text-xs p-3" style={{ color: "var(--text-muted)" }}>Nothing sent yet.</p>}
                {history.map((h) => {
                  let shown = h.url;
                  try { const u = new URL(h.url); shown = u.pathname + u.search; } catch { /* keep */ }
                  return (
                    <div key={h.id} className="rp-ep" style={{ cursor: "pointer" }} onClick={() => openHistory(h)} title={`${h.method} ${h.url}`}>
                      <MethodChip m={h.method} small />
                      <span style={{ flex: 1, minWidth: 0, fontSize: 12, fontFamily: "ui-monospace, monospace", color: "var(--text-primary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{shown}</span>
                      <span style={{ fontSize: 11, fontWeight: 700, color: statusColor(h.response_status || 0) }}>{h.response_status ?? "-"}</span>
                      <span style={{ fontSize: 10, color: "var(--text-muted)", width: 22, textAlign: "right" }}>{ago(h.created_at)}</span>
                      <button className="menu-btn" style={{ width: 22, height: 22 }} aria-label="Delete" onClick={async (ev) => { ev.stopPropagation(); await api.deleteManualHistoryItem(h.id).catch(() => {}); loadHistory(); }}><X style={{ width: 11, height: 11 }} /></button>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </aside>

        {/* ── workspace ── */}
        <section className="rp-work">
          {/* tab strip */}
          <div className="flex items-end gap-1 overflow-x-auto" style={{ paddingBottom: 0 }}>
            {tabs.map((t) => {
              const fl = tl(t);
              return (
                <div key={t.id} className={`rp-tab ${t.id === tab.id ? "active" : ""}`} onClick={() => setActiveId(t.id)} title={`${fl.method} ${fl.path}`}>
                  {t.sending && <span className="animate-spin" style={{ width: 10, height: 10, border: "2px solid var(--accent)", borderTopColor: "transparent", borderRadius: "50%", display: "inline-block" }} />}
                  <span style={{ color: METHOD_COLOR[fl.method] || "var(--text-muted)", fontWeight: 800 }}>{fl.method || "?"}</span>
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", fontFamily: "ui-monospace, monospace", fontWeight: 500 }}>{fl.path.length > 26 ? fl.path.slice(0, 25) + "…" : fl.path || "new"}</span>
                  <button className="menu-btn" style={{ width: 18, height: 18 }} aria-label="Close tab" onClick={(e) => { e.stopPropagation(); closeTab(t.id); }}><X style={{ width: 11, height: 11 }} /></button>
                </div>
              );
            })}
            <button className="menu-btn" onClick={newBlankTab} title="New tab" aria-label="New tab" style={{ marginBottom: 2 }}><Plus style={{ width: 16, height: 16 }} /></button>
          </div>

          {/* toolbar */}
          <div className="card p-3 mb-4" style={{ borderTopLeftRadius: 0 }}>
            <div className="flex items-center flex-wrap gap-2">
              {tab.sending ? (
                <button className="btn-secondary" onClick={() => cancel(tab.id)}><Ban style={{ width: 14, height: 14 }} /> Cancel</button>
              ) : (
                <button className="btn-primary" onClick={() => send(tab.id)} title="Send (Ctrl + Enter)"><Send style={{ width: 14, height: 14 }} /> Send</button>
              )}
              <select className="form-select" style={{ width: "auto", minWidth: 170 }} value={tab.targetId} onChange={(e) => onTargetChange(e.target.value)} aria-label="Target">
                <option value="">No target (full URL)</option>
                {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
              <input className="form-input" style={{ flex: 1, minWidth: 200, fontFamily: "ui-monospace, monospace", fontSize: "0.8rem" }} placeholder="http://host:port"
                     value={tab.baseUrl} onChange={(e) => updateTab(tab.id, { baseUrl: e.target.value })} aria-label="Target URL" />
              <button className="btn-secondary" onClick={() => setVarsOpen(true)} title="{{variables}} replaced when sending"><Braces style={{ width: 14, height: 14 }} /> Variables{varCount ? ` (${varCount})` : ""}</button>
              <button className="btn-secondary" onClick={copyCurl} title="Copy as cURL"><Terminal style={{ width: 14, height: 14 }} /> cURL</button>
              <button className="btn-secondary" onClick={duplicateTab} title="Duplicate tab"><Layers style={{ width: 14, height: 14 }} /></button>
            </div>
            <div className="flex items-center flex-wrap gap-4 mt-3 text-xs" style={{ color: "var(--text-secondary)" }}>
              <label className="flex items-center gap-1.5" style={{ opacity: tab.targetId ? 1 : 0.5 }}>
                <input type="checkbox" checked={tab.useAuth && !!tab.targetId} disabled={!tab.targetId} onChange={(e) => updateTab(tab.id, { useAuth: e.target.checked })} />
                Use target's authentication{tabHasAuth ? ` (${tabTarget.auth_config.auth_type})` : tab.targetId ? " — none configured" : ""}
              </label>
              {tab.useAuth && tabHasAuth && ["login_flow", "oauth2_client_credentials"].includes(tabTarget.auth_config.auth_type) && (
                <>
                  <button className="rp-sub" style={{ padding: "0.15rem 0.5rem" }} disabled={tab.sending}
                          onClick={() => send(tab.id, { refreshAuth: true })} title="Log in again instead of reusing the last ~50s login">
                    <RotateCcw style={{ width: 11, height: 11, display: "inline", marginRight: 3 }} />Refresh auth
                  </button>
                  {tab.response && tab.response.auth_from_cache !== null && tab.response.auth_from_cache !== undefined && (
                    <span className="chip" title={tab.response.auth_from_cache ? "Reused a login from the last ~50s instead of logging in again for this request." : "This request triggered a fresh login."}>
                      {tab.response.auth_from_cache ? "auth: cached" : "auth: fresh login"}
                    </span>
                  )}
                </>
              )}
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={tab.followRedirects} onChange={(e) => updateTab(tab.id, { followRedirects: e.target.checked })} />
                Follow redirects
              </label>
              {toast && <span className="chip chip-info">{toast}</span>}
            </div>
          </div>

          {/* finding evidence banner */}
          {tab.note && (
            <div className="card p-3 mb-4" style={{ borderLeft: "4px solid var(--warning)" }}>
              <div className="flex items-start justify-between gap-3">
                <div className="text-xs font-bold" style={{ color: "var(--text-primary)" }}>From finding: {tab.noteTitle || "scan evidence"}</div>
                <button className="menu-btn" style={{ width: 20, height: 20 }} aria-label="Dismiss" onClick={() => updateTab(tab.id, { note: "", noteTitle: "" })}><X style={{ width: 12, height: 12 }} /></button>
              </div>
              <pre className="text-xs mt-2" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: 110, overflow: "auto", color: "var(--text-secondary)", fontFamily: "ui-monospace, monospace" }}>{tab.note}</pre>
              <p className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>This is what the scanner sent. Edit the request below to reproduce or refine it.</p>
            </div>
          )}

          {/* panes */}
          <div className="rp-panes">
            <div className="card rp-pane">
              <div className="flex items-center justify-between gap-2 px-3 py-2" style={{ borderBottom: "1px solid var(--border)" }}>
                <div className="flex items-center gap-1">
                  <span className="text-xs font-bold mr-1" style={{ color: "var(--text-primary)" }}>Request</span>
                  <button className={`rp-sub ${tab.bodyMode === "raw" ? "active" : ""}`} onClick={() => updateTab(tab.id, { bodyMode: "raw" })} title="Plain HTTP request text">
                    <Code style={{ width: 12, height: 12, display: "inline", marginRight: 3 }} />Raw
                  </button>
                  <button className={`rp-sub ${tab.bodyMode === "formdata" ? "active" : ""}`} onClick={() => switchToFormData(tab)} title="Multipart/form-data with a real file - for upload endpoints">
                    <Upload style={{ width: 12, height: 12, display: "inline", marginRight: 3 }} />Form Data
                  </button>
                </div>
                <div className="flex items-center gap-2">
                  {tab.useAuth && tabHasAuth && <span className="chip chip-ok" title="The token / cookie is added by the server when you press Send. See the 'Sent request' tab for the final request.">auth applied on send</span>}
                  {tab.bodyMode === "raw" && unresolved.length > 0 && (
                    <button className="chip chip-warn" style={{ cursor: "pointer" }} onClick={() => setVarsOpen(true)} title="Click to set values">
                      unresolved: {unresolved.slice(0, 3).join(", ")}{unresolved.length > 3 ? ` +${unresolved.length - 3}` : ""}
                    </button>
                  )}
                  {tab.bodyMode === "raw" && tab.raw !== tab.orig && (
                    <button className="menu-btn" style={{ width: "auto", padding: "0 .5rem", gap: 4, fontSize: 11 }} onClick={() => updateTab(tab.id, { raw: tab.orig })} title="Reset to the original request">
                      <RotateCcw style={{ width: 12, height: 12 }} /> Reset
                    </button>
                  )}
                </div>
              </div>
              {tab.bodyMode === "formdata" ? (
                <FormDataEditor tab={tab} updateTab={updateTab} />
              ) : (
                <textarea className="rp-editor" spellCheck={false} autoCapitalize="off" autoCorrect="off" value={tab.raw}
                          onChange={(e) => updateTab(tab.id, { raw: e.target.value })}
                          onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); send(tab.id); } }}
                          aria-label="Raw request" />
              )}
            </div>

            <ResponsePane tab={tab} onView={(v) => updateTab(tab.id, { view: v })} />
          </div>
        </section>
      </div>

      {varsOpen && (
        <VariablesModal email={me?.email} targetId={tab.targetId} targetName={tabTarget?.name} cache={epCache}
                        onClose={() => setVarsOpen(false)} onSaved={() => setVarsVersion((v) => v + 1)} />
      )}
    </div>
  );
}

/* ── variables editor ──────────────────────────────────────────────────── */
function VariablesModal({ email, targetId, targetName, cache, onClose, onSaved }) {
  const [rows, setRows] = useState(() => Object.entries(readVars(email, targetId)).map(([k, v]) => ({ k, v })));
  const [detected, setDetected] = useState([]);

  useEffect(() => {
    let alive = true;
    (async () => {
      if (!targetId) return;
      const list = cache.current[targetId] || await api.listEndpoints(targetId).catch(() => []);
      cache.current[targetId] = list;
      if (alive) setDetected(H.detectVariables(list));
    })();
    return () => { alive = false; };
  }, [targetId, cache]);

  const names = new Set(rows.map((r) => r.k.trim()));
  const missing = detected.filter((d) => !names.has(d));

  function save() {
    const obj = {};
    rows.forEach((r) => { const k = r.k.trim(); if (k) obj[k] = r.v; });
    writeVars(email, targetId, obj);
    onSaved();
    onClose();
  }

  return (
    <Modal title={`Variables${targetName ? ` — ${targetName}` : ""}`} onClose={onClose} maxWidth="38rem"
           footer={<><button className="btn-secondary" onClick={onClose}>Cancel</button><button className="btn-primary" onClick={save}>Save</button></>}>
      <p className="text-xs mb-3" style={{ color: "var(--text-muted)" }}>
        <code>{"{{name}}"}</code> (and <code>{"{name}"}</code> in URLs) is replaced with the value below when you press Send, anywhere in the URL, headers or body.
        Values are stored in this browser only.
      </p>
      {missing.length > 0 && (
        <div className="mb-3">
          <div className="text-xs mb-1" style={{ color: "var(--text-secondary)", fontWeight: 600 }}>Used by this target's collection:</div>
          <div className="flex flex-wrap gap-1.5">
            {missing.map((m) => <button key={m} className="chip chip-info" style={{ cursor: "pointer" }} onClick={() => setRows((r) => [...r, { k: m, v: "" }])}>+ {m}</button>)}
          </div>
        </div>
      )}
      <div className="space-y-2" style={{ maxHeight: 280, overflowY: "auto" }}>
        {rows.length === 0 && <p className="text-xs" style={{ color: "var(--text-muted)" }}>No variables yet.</p>}
        {rows.map((r, i) => (
          <div key={i} className="flex gap-2">
            <input className="form-input" style={{ width: "36%", fontFamily: "ui-monospace, monospace", fontSize: "0.8rem" }} placeholder="name" value={r.k} onChange={(e) => setRows((rs) => rs.map((x, j) => (j === i ? { ...x, k: e.target.value } : x)))} />
            <input className="form-input" style={{ flex: 1, fontFamily: "ui-monospace, monospace", fontSize: "0.8rem" }} placeholder="value" value={r.v} onChange={(e) => setRows((rs) => rs.map((x, j) => (j === i ? { ...x, v: e.target.value } : x)))} />
            <button className="menu-btn" aria-label="Remove" onClick={() => setRows((rs) => rs.filter((_, j) => j !== i))}><Trash2 style={{ width: 14, height: 14 }} /></button>
          </div>
        ))}
      </div>
      <button className="btn-secondary mt-3" onClick={() => setRows((r) => [...r, { k: "", v: "" }])}><Plus style={{ width: 14, height: 14 }} /> Add variable</button>
    </Modal>
  );
}
