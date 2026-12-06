import React, { useEffect, useRef, useState, useMemo, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import {
  Plus, Search, MoreVertical, Pencil, KeyRound, Upload, Send, Radar, Activity, Copy, Eraser,
  Trash2, ExternalLink, Network, Target as TargetIcon, X, CheckCircle2, AlertTriangle,
} from "lucide-react";
import { api } from "../api";
import { Modal } from "../components/Modal.jsx";

const AUTH_LABEL = {
  none: "No auth", api_key: "API key", bearer_static: "Bearer token", basic: "Basic auth",
  login_flow: "Login flow", cookie_static: "Session cookie", jwt_bearer: "JWT (generated)",
  oauth2_client_credentials: "OAuth2 client",
};
const ACCENTS = ["#8b5cf6", "#3b82f6", "#14b8a6", "#f59e0b", "#ec4899", "#84cc16", "#06b6d4", "#f97316"];
const accentFor = (id) => ACCENTS[[...String(id)].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7) % ACCENTS.length];

function ago(iso) {
  if (!iso) return "never";
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z");
  if (isNaN(d)) return "never";
  const mins = Math.max(0, Math.round((Date.now() - d.getTime()) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  if (mins < 1440) return `${Math.round(mins / 60)}h ago`;
  return `${Math.round(mins / 1440)}d ago`;
}

function TargetForm({ initial, onSubmit, onCancel, submitLabel }) {
  const [name, setName] = useState(initial?.name || "");
  const [baseUrl, setBaseUrl] = useState(initial?.base_url || "");
  const [description, setDescription] = useState(initial?.description || "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const localhostWarn = /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(:|\/|$)/i.test(baseUrl.trim());

  async function submit(e) {
    e.preventDefault();
    setBusy(true); setError("");
    try { await onSubmit({ name, base_url: baseUrl, description }); }
    catch (err) { setError(err.message || "Something went wrong"); setBusy(false); }
  }

  return (
    <form onSubmit={submit}>
      <div className="space-y-4">
        <div>
          <label className="form-label">Name</label>
          <input className="form-input" value={name} onChange={(e) => setName(e.target.value)} required autoFocus maxLength={120} placeholder="e.g. Payments API (staging)" />
        </div>
        <div>
          <label className="form-label">Base URL</label>
          <input className="form-input" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} required placeholder="http://host:port  or  https://api.example.com" />
          {localhostWarn && (
            <p className="text-xs mt-1.5" style={{ color: "var(--warning)" }}>
              Scans run inside the backend container, where <b>localhost</b> means the container itself. Use the target's container
              name (e.g. <code>http://dvwa:80</code>) or <code>host.docker.internal</code>.
            </p>
          )}
        </div>
        <div>
          <label className="form-label">Description <span style={{ color: "var(--text-muted)", fontWeight: 400 }}>(optional)</span></label>
          <input className="form-input" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Environment, owner, notes…" />
        </div>
        {error && <div className="alert-error">{error}</div>}
      </div>
      <div className="flex justify-end gap-2 mt-5">
        <button type="button" className="btn-secondary" onClick={onCancel} disabled={busy}>Cancel</button>
        <button className="btn-primary" disabled={busy}>{busy ? "Saving…" : submitLabel}</button>
      </div>
    </form>
  );
}

function TargetCard({ t, can, menuOpen, setMenuOpen, testing, testResult, onAction, onDismissTest }) {
  const navigate = useNavigate();
  const accent = accentFor(t.id);
  const authType = t.auth_config?.auth_type || "none";
  const hasAuth = authType !== "none";
  const menuRef = useRef(null);

  useEffect(() => {
    if (!menuOpen) return;
    const close = (e) => { if (menuRef.current && !menuRef.current.contains(e.target)) setMenuOpen(false); };
    const esc = (e) => { if (e.key === "Escape") setMenuOpen(false); };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [menuOpen, setMenuOpen]);

  const item = (key, Icon, label, extra = {}) => (
    <button key={key} className={`menu-item ${extra.danger ? "danger" : ""}`} disabled={extra.disabled}
            onClick={(e) => { e.stopPropagation(); setMenuOpen(false); onAction(key, t); }}>
      <Icon /> {label}
    </button>
  );

  return (
    <div className="tg-card p-5 flex flex-col" onClick={() => navigate(`/targets/${t.id}`)} style={{ zIndex: menuOpen ? 30 : "auto" }}>
      <div className="flex items-start gap-3">
        <div style={{ width: 42, height: 42, borderRadius: 12, background: `${accent}26`, color: accent, display: "flex", alignItems: "center", justifyContent: "center", fontWeight: 800, fontSize: 18, flexShrink: 0 }}>
          {(t.name || "?").trim().charAt(0).toUpperCase()}
        </div>
        <div className="flex-1 min-w-0">
          <div className="tg-name font-semibold truncate" title={t.name}>{t.name}</div>
          <div className="tg-url text-xs truncate mt-0.5" title={t.base_url}>{t.base_url}</div>
        </div>

        <div ref={menuRef} onClick={(e) => e.stopPropagation()}>
          <button className="menu-btn" aria-label={`Actions for ${t.name}`} aria-haspopup="menu" aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>
            <MoreVertical style={{ width: 17, height: 17 }} />
          </button>
          {menuOpen && (
            <div className="menu-pop" role="menu">
              {item("open", ExternalLink, "Open target")}
              {can("targets:write") && item("auth", KeyRound, "Configure authentication")}
              {can("targets:write") && item("import", Upload, "Import API definition")}
              <div className="menu-sep" />
              {can("manual:run") && item("repeater", Send, "Open in Repeater")}
              {can("scans:run") && item("scan", Radar, "Start scan")}
              {can("targets:write") && item("test", Activity, "Test connection", { disabled: testing })}
              <div className="menu-sep" />
              {can("targets:write") && item("edit", Pencil, "Edit details")}
              {item("copy", Copy, "Copy base URL")}
              {can("targets:write") && item("clear", Eraser, "Clear imported endpoints", { disabled: !t.endpoint_count })}
              {can("targets:write") && <div className="menu-sep" />}
              {can("targets:write") && item("delete", Trash2, "Delete target", { danger: true })}
            </div>
          )}
        </div>
      </div>

      {t.description && (
        <p className="text-sm mt-3" style={{ color: "var(--text-secondary)", display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden" }}>{t.description}</p>
      )}

      <div className="flex flex-wrap gap-2 mt-4">
        <span className={`chip ${hasAuth ? "chip-ok" : "chip-warn"}`}><KeyRound style={{ width: 11, height: 11 }} />{AUTH_LABEL[authType] || authType}</span>
        <span className={`chip ${t.endpoint_count ? "chip-info" : ""}`}><Network style={{ width: 11, height: 11 }} />{t.endpoint_count} endpoint{t.endpoint_count === 1 ? "" : "s"}</span>
      </div>

      {(testing || testResult) && (
        <div className={`mt-3 text-xs rounded-lg px-3 py-2 flex items-start gap-2 ${testResult?.ok ? "alert-success" : testing ? "alert-info" : "alert-error"}`}
             style={{ fontWeight: 500 }} onClick={(e) => e.stopPropagation()}>
          {testing ? <span>Testing connection…</span> : (
            <>
              {testResult.ok ? <CheckCircle2 style={{ width: 14, height: 14, flexShrink: 0, marginTop: 1 }} /> : <AlertTriangle style={{ width: 14, height: 14, flexShrink: 0, marginTop: 1 }} />}
              <span className="flex-1">
                {testResult.ok ? `Reachable · HTTP ${testResult.status_code} · ${testResult.elapsed_ms} ms${testResult.server ? ` · ${testResult.server}` : ""}` : testResult.detail}
              </span>
              <button onClick={onDismissTest} aria-label="Dismiss" style={{ background: "none", border: "none", color: "inherit", cursor: "pointer" }}><X style={{ width: 13, height: 13 }} /></button>
            </>
          )}
        </div>
      )}

      <div className="mt-auto pt-4">
        <div className="flex items-center justify-between text-xs pt-3" style={{ borderTop: "1px solid var(--border)", color: "var(--text-muted)" }}>
          <span><b style={{ color: "var(--text-primary)" }}>{t.scan_count}</b> scans</span>
          <span><b style={{ color: "var(--text-primary)" }}>{t.finding_count}</b> findings</span>
          <span>last scan {ago(t.last_scan_at)}</span>
        </div>
      </div>
    </div>
  );
}

export default function Targets() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState(null);
  const [me, setMe] = useState(null);
  const [query, setQuery] = useState("");
  const [menuFor, setMenuFor] = useState(null);       // target id whose menu is open
  const [modal, setModal] = useState(null);           // {type: "add" | "edit" | "delete" | "clear", target?}
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [tests, setTests] = useState({});             // id -> {pending, result}

  const load = useCallback(async () => {
    try { setTargets(await api.listTargets()); }
    catch (err) { setError(err.message || "Failed to load targets"); setTargets([]); }
  }, []);
  useEffect(() => { load(); api.me().then(setMe).catch(() => {}); }, [load]);

  const perms = useMemo(() => new Set(me?.permissions || []), [me]);
  const can = (p) => perms.has(p);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (targets || []).filter((t) => !q || `${t.name} ${t.base_url} ${t.description}`.toLowerCase().includes(q));
  }, [targets, query]);

  async function runTest(t) {
    setTests((s) => ({ ...s, [t.id]: { pending: true } }));
    try { const r = await api.testTarget(t.id); setTests((s) => ({ ...s, [t.id]: { result: r } })); }
    catch (err) { setTests((s) => ({ ...s, [t.id]: { result: { ok: false, detail: err.message || "Test failed" } } })); }
  }

  async function onAction(key, t) {
    setError(""); setMessage("");
    switch (key) {
      case "open": navigate(`/targets/${t.id}`); break;
      case "auth": navigate(`/targets/${t.id}#auth`); break;
      case "import": navigate(`/targets/${t.id}#import`); break;
      case "repeater": navigate(`/repeater?target=${t.id}`); break;
      case "scan": navigate("/scans", { state: { targetId: t.id } }); break;
      case "test": runTest(t); break;
      case "edit": setModal({ type: "edit", target: t }); break;
      case "clear": setModal({ type: "clear", target: t }); break;
      case "delete": setModal({ type: "delete", target: t }); break;
      case "copy":
        try { await navigator.clipboard.writeText(t.base_url); setMessage("Base URL copied to clipboard."); }
        catch { setError("Could not access the clipboard in this browser."); }
        break;
      default: break;
    }
  }

  async function confirmDanger() {
    const { type, target } = modal;
    setBusy(true); setError("");
    try {
      if (type === "delete") { await api.deleteTarget(target.id); setMessage(`Target "${target.name}" deleted.`); }
      else { const r = await api.clearEndpoints(target.id); setMessage(`Removed ${r.deleted} endpoint(s) from "${target.name}".`); }
      setModal(null); await load();
    } catch (err) { setError(err.message || "Action failed."); setModal(null); }
    finally { setBusy(false); }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-4">
        <div>
          <h1 className="page-title">Targets</h1>
          <p className="page-subtitle">APIs and web apps registered for scanning and manual testing.</p>
        </div>
        <div className="flex items-center gap-2">
          <div style={{ position: "relative" }}>
            <Search style={{ position: "absolute", left: 11, top: 11, width: 15, height: 15, color: "var(--text-muted)" }} />
            <input className="form-input" style={{ width: 240, paddingLeft: 33 }} placeholder="Search targets…" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          {can("targets:write") && (
            <button className="btn-primary" onClick={() => setModal({ type: "add" })}><Plus style={{ width: 15, height: 15 }} /> Add target</button>
          )}
        </div>
      </div>

      {message && <div className="alert-success">{message}</div>}
      {error && <div className="alert-error">{error}</div>}

      {targets === null ? (
        <p style={{ color: "var(--text-muted)" }}>Loading…</p>
      ) : targets.length === 0 ? (
        <div className="card p-12 text-center">
          <TargetIcon style={{ width: 36, height: 36, color: "var(--accent)", margin: "0 auto 12px", opacity: 0.8 }} />
          <p className="font-semibold" style={{ color: "var(--text-primary)" }}>No targets yet</p>
          <p className="text-sm mt-1 mb-4" style={{ color: "var(--text-muted)" }}>Add the API you want to test, then import its OpenAPI or Postman collection.</p>
          {can("targets:write") && <button className="btn-primary" onClick={() => setModal({ type: "add" })}><Plus style={{ width: 15, height: 15 }} /> Add your first target</button>}
        </div>
      ) : shown.length === 0 ? (
        <p style={{ color: "var(--text-muted)" }}>No targets match “{query}”.</p>
      ) : (
        <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))" }}>
          {shown.map((t) => (
            <TargetCard key={t.id} t={t} can={can}
              menuOpen={menuFor === t.id} setMenuOpen={(v) => setMenuFor(v ? t.id : null)}
              testing={!!tests[t.id]?.pending} testResult={tests[t.id]?.result}
              onAction={onAction} onDismissTest={() => setTests((s) => { const n = { ...s }; delete n[t.id]; return n; })} />
          ))}
        </div>
      )}

      {modal?.type === "add" && (
        <Modal title="Add target" onClose={() => setModal(null)}>
          <TargetForm submitLabel="Add target" onCancel={() => setModal(null)}
            onSubmit={async (v) => { await api.createTarget(v); setModal(null); setMessage(`Target "${v.name.trim()}" added. Next: configure authentication and import its API definition.`); await load(); }} />
        </Modal>
      )}
      {modal?.type === "edit" && (
        <Modal title="Edit target" onClose={() => setModal(null)}>
          <TargetForm initial={modal.target} submitLabel="Save changes" onCancel={() => setModal(null)}
            onSubmit={async (v) => { await api.updateTarget(modal.target.id, v); setModal(null); setMessage("Target updated."); await load(); }} />
        </Modal>
      )}
      {(modal?.type === "delete" || modal?.type === "clear") && (
        <Modal busy={busy} onClose={() => setModal(null)}
               title={modal.type === "delete" ? "Delete target?" : "Clear imported endpoints?"}
               footer={<>
                 <button className="btn-secondary" onClick={() => setModal(null)} disabled={busy}>Cancel</button>
                 <button className="btn-danger" onClick={confirmDanger} disabled={busy}>
                   {busy ? "Working…" : modal.type === "delete" ? "Delete target" : "Clear endpoints"}
                 </button>
               </>}>
          {modal.type === "delete" ? (
            <p className="text-sm" style={{ color: "var(--text-secondary)" }}>
              <b style={{ color: "var(--text-primary)" }}>{modal.target.name}</b> and everything under it will be permanently deleted:
              {" "}{modal.target.endpoint_count} endpoint(s), {modal.target.scan_count} scan(s) and {modal.target.finding_count} finding(s). This cannot be undone.
            </p>
          ) : (
            <p className="text-sm" style={{ color: "var(--text-secondary)" }}>
              Removes the {modal.target.endpoint_count} endpoint(s) imported for <b style={{ color: "var(--text-primary)" }}>{modal.target.name}</b>.
              Existing scans and findings are kept. You can import the collection again afterwards.
            </p>
          )}
        </Modal>
      )}
    </div>
  );
}
