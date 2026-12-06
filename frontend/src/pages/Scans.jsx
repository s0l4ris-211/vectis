import React, { useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Play, Trash2, MoreVertical, FileText, FileCode, FileSpreadsheet, UploadCloud, Ban,
  Radar, Clock, CheckCircle2, XCircle, Layers, Target as TargetIcon,
} from "lucide-react";
import { api } from "../api";
import { Modal } from "../components/Modal.jsx";

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return null;
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60), s = seconds % 60;
  return s > 0 ? `${m}m ${s}s` : `${m}m`;
}

function toUtc(dt) { return dt ? new Date(dt.endsWith("Z") ? dt : dt + "Z") : null; }

function ScanTimer({ startedAt, status }) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    if (status !== "running" || !startedAt) return;
    const start = toUtc(startedAt).getTime();
    setElapsed(Math.max(0, Math.floor((Date.now() - start) / 1000)));
    const interval = setInterval(() => setElapsed(Math.max(0, Math.floor((Date.now() - start) / 1000))), 1000);
    return () => clearInterval(interval);
  }, [status, startedAt]);
  if (status !== "running") return null;
  return <span className="chip chip-warn">⏱ {formatDuration(elapsed)}</span>;
}

const STATUS_ICON = { queued: Clock, running: Radar, completed: CheckCircle2, failed: XCircle, cancelled: Ban };

function ScanCard({ s, onCancel, onFindings, onDownload, onPush, menuOpen, setMenuOpen }) {
  const Icon = STATUS_ICON[s.status] || Clock;
  const durationSecs = s.started_at && s.finished_at ? Math.floor((toUtc(s.finished_at) - toUtc(s.started_at)) / 1000) : null;
  const menuRef = React.useRef(null);

  useEffect(() => {
    if (!menuOpen) return;
    const close = (e) => { if (menuRef.current && !menuRef.current.contains(e.target)) setMenuOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [menuOpen, setMenuOpen]);

  return (
    <div className="card p-4" style={{ position: "relative" }}>
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0">
          <div style={{ width: 36, height: 36, borderRadius: 10, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, background: "var(--accent-bg)" }}>
            <Icon style={{ width: 17, height: 17, color: "var(--accent)" }} className={s.status === "running" ? "animate-spin" : ""} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-semibold truncate" style={{ color: "var(--text-primary)" }}>{s.name}</span>
              <span className={`status-pill status-${s.status}`}>{s.status}</span>
              <ScanTimer startedAt={s.started_at} status={s.status} />
              {s.status === "completed" && durationSecs !== null && (
                <span className="text-xs" style={{ color: "var(--text-muted)" }}>in {formatDuration(durationSecs)}</span>
              )}
            </div>
            <div className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>
              {s.requests_sent} requests · {s.modules_enabled.join(", ")}
            </div>
            {s.error_message && <div className="text-xs mt-1" style={{ color: "var(--danger)" }}>{s.error_message}</div>}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {(s.status === "running" || s.status === "queued") && (
            <button className="btn-secondary" style={{ padding: "0.3rem 0.7rem", fontSize: "0.75rem" }} onClick={() => onCancel(s)}>Cancel</button>
          )}
          {s.status === "completed" && (
            <>
              <button className="btn-primary" style={{ padding: "0.3rem 0.8rem", fontSize: "0.75rem" }} onClick={() => onFindings(s)}>Findings</button>
              <div ref={menuRef} style={{ position: "relative" }}>
                <button className="menu-btn" aria-haspopup="menu" aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>
                  <MoreVertical style={{ width: 16, height: 16 }} />
                </button>
                {menuOpen && (
                  <div className="menu-pop" role="menu">
                    <button className="menu-item" onClick={() => { setMenuOpen(false); onDownload(s, "html"); }}><FileText /> Download HTML</button>
                    <button className="menu-item" onClick={() => { setMenuOpen(false); onDownload(s, "pdf"); }}><FileText /> Download PDF</button>
                    <button className="menu-item" onClick={() => { setMenuOpen(false); onDownload(s, "xml"); }}><FileCode /> Download XML</button>
                    <div className="menu-sep" />
                    <button className="menu-item" onClick={() => { setMenuOpen(false); onPush(s); }}><UploadCloud /> Sync to DefectDojo</button>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export default function Scans() {
  const location = useLocation();
  const navigate = useNavigate();
  const [targets, setTargets] = useState([]);
  const [scans, setScans] = useState([]);
  const [modes, setModes] = useState({});
  const [categories, setCategories] = useState({});
  const [suites, setSuites] = useState([]);

  const [bulkMode, setBulkMode] = useState(false);
  const [targetId, setTargetId] = useState(location.state?.targetId || "");
  const [targetIds, setTargetIds] = useState([]);
  const [mode, setMode] = useState("regular");
  const [testSuiteId, setTestSuiteId] = useState("");
  const [customModules, setCustomModules] = useState([]);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [starting, setStarting] = useState(false);
  const [menuForScan, setMenuForScan] = useState(null);

  const [pushModalScanId, setPushModalScanId] = useState(null);
  const [pushForm, setPushForm] = useState({ defectdojo_url: "", api_key: "", engagement_id: "", verify_tls: true });
  const [pushMessage, setPushMessage] = useState("");
  const [clearDialog, setClearDialog] = useState(false);
  const [clearing, setClearing] = useState(false);

  async function clearHistory(alsoFindings) {
    setClearing(true);
    try {
      for (const sc of scans.filter((x) => x.status !== "running")) {
        await api.deleteScan(sc.id, !alsoFindings).catch(() => null);
      }
    } finally {
      setClearing(false);
      setClearDialog(false);
      load();
    }
  }

  async function load() {
    const [t, s, m, c, ts] = await Promise.allSettled([
      api.listTargets(), api.listScans(), api.listScanModes(), api.listModuleCategories(), api.listTestSuites(),
    ]);
    if (t.status === "fulfilled") { setTargets(t.value); if (!targetId && t.value.length) setTargetId(t.value[0].id); }
    if (s.status === "fulfilled") setScans(s.value);
    if (m.status === "fulfilled") setModes(m.value);
    if (c.status === "fulfilled") setCategories(c.value);
    if (ts.status === "fulfilled") setSuites(ts.value);
    const failed = [t, s, m, c, ts].find((r) => r.status === "rejected");
    if (failed) setError(failed.reason?.message || "Some data failed to load - try refreshing.");
  }
  useEffect(() => { load(); }, []);
  useEffect(() => {
    const interval = setInterval(async () => setScans(await api.listScans()), 4000);
    return () => clearInterval(interval);
  }, []);

  function toggleModule(m) {
    setCustomModules((prev) => prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]);
  }
  function toggleCategory(mods) {
    const allSelected = mods.every((m) => customModules.includes(m));
    setCustomModules((prev) => allSelected ? prev.filter((m) => !mods.includes(m)) : Array.from(new Set([...prev, ...mods])));
  }
  function toggleBulkTarget(id) {
    setTargetIds((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]);
  }

  async function handleCreate(e) {
    e.preventDefault();
    setError(""); setStarting(true);
    const basePayload = { name, modules_enabled: mode === "custom" ? customModules : [], test_suite_id: testSuiteId || null };
    try {
      if (bulkMode) {
        if (targetIds.length === 0) { setError("Select at least one target."); setStarting(false); return; }
        await api.createBulkScan({ ...basePayload, target_ids: targetIds }, mode);
      } else {
        if (!targetId) { setError("Select a target."); setStarting(false); return; }
        await api.createScan({ ...basePayload, target_id: targetId }, mode);
      }
      setName("");
      await load();
    } catch (err) { setError(err.message); }
    finally { setStarting(false); }
  }

  async function download(scan, fmt) {
    const resp = await fetch(`/api/reports/${scan.id}/${fmt}`, { headers: { Authorization: `Bearer ${localStorage.getItem("apisec_token")}` } });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      setError(err.detail || `Could not download the ${fmt.toUpperCase()} report (HTTP ${resp.status}).`);
      return;
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `report-${scan.id}.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function openPushModal(scan) {
    api.getDefectDojoSettings().then((s) => setPushForm({
      defectdojo_url: s.defectdojo_url || "", api_key: s.defectdojo_api_key || "",
      engagement_id: s.defectdojo_engagement_id || "", verify_tls: s.defectdojo_verify_tls,
    }));
    setPushMessage("");
    setPushModalScanId(scan.id);
  }

  async function submitPush() {
    setPushMessage("");
    try {
      await api.pushDefectDojo(pushModalScanId, { ...pushForm, engagement_id: pushForm.engagement_id ? parseInt(pushForm.engagement_id, 10) : null });
      setPushMessage("Pushed successfully.");
    } catch (err) { setPushMessage(err.message); }
  }

  async function cancelScan(scan) {
    if (!window.confirm(`Cancel scan "${scan.name}"?`)) return;
    await api.cancelScan(scan.id).catch(() => null);
    load();
  }

  const runningCount = scans.filter((s) => s.status === "running" || s.status === "queued").length;

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Scans</h1>
          <p className="page-subtitle">Start a new scan, or review past runs.</p>
        </div>
        {runningCount > 0 && <span className="chip chip-warn">{runningCount} running</span>}
      </div>

      <form onSubmit={handleCreate} className="card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <button type="button" className={!bulkMode ? "btn-primary" : "btn-secondary"} style={{ padding: "0.35rem 0.9rem", fontSize: "0.8rem" }} onClick={() => setBulkMode(false)}>Single target</button>
          <button type="button" className={bulkMode ? "btn-primary" : "btn-secondary"} style={{ padding: "0.35rem 0.9rem", fontSize: "0.8rem" }} onClick={() => setBulkMode(true)}>
            <Layers style={{ width: 13, height: 13 }} /> Bulk (multiple targets)
          </button>
        </div>

        {!bulkMode ? (
          <div>
            <label className="form-label">Target</label>
            <select className="form-select" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              {targets.length === 0 && <option value="">No targets yet</option>}
              {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </div>
        ) : (
          <div>
            <label className="form-label">Targets</label>
            <div className="flex flex-wrap gap-2">
              {targets.map((t) => (
                <label key={t.id} className="chip" style={{ cursor: "pointer", background: targetIds.includes(t.id) ? "var(--accent-bg)" : "var(--surface-3)", borderColor: targetIds.includes(t.id) ? "var(--accent)" : "var(--border)", color: targetIds.includes(t.id) ? "var(--accent)" : "var(--text-secondary)" }}>
                  <input type="checkbox" style={{ display: "none" }} checked={targetIds.includes(t.id)} onChange={() => toggleBulkTarget(t.id)} />
                  <TargetIcon style={{ width: 11, height: 11 }} /> {t.name}
                </label>
              ))}
              {targets.length === 0 && <p className="text-xs" style={{ color: "var(--text-muted)" }}>No targets yet.</p>}
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="form-label">Mode</label>
            <select className="form-select" value={mode} onChange={(e) => setMode(e.target.value)}>
              {Object.keys(modes).map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
            {modes[mode] && <p className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>{modes[mode].description}</p>}
          </div>
          <div>
            <label className="form-label">Test suite <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>(optional, overrides mode)</span></label>
            <select className="form-select" value={testSuiteId} onChange={(e) => setTestSuiteId(e.target.value)}>
              <option value="">None - use mode above</option>
              {suites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </div>
          <div>
            <label className="form-label">Scan name <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>(optional)</span></label>
            <input className="form-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. pre-release sweep" />
          </div>
        </div>

        {mode === "custom" && !testSuiteId && (
          <div>
            <label className="form-label">Tests by category</label>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {Object.entries(categories).map(([category, mods]) => {
                const allSelected = mods.length > 0 && mods.every((m) => customModules.includes(m));
                return (
                  <div key={category} className="card" style={{ padding: "0.75rem" }}>
                    <label className="flex items-center gap-2 font-medium text-sm mb-2 cursor-pointer" style={{ color: "var(--text-primary)" }}>
                      <input type="checkbox" checked={allSelected} onChange={() => toggleCategory(mods)} />
                      {category}
                    </label>
                    <div className="flex flex-wrap gap-1.5 pl-1">
                      {mods.map((m) => (
                        <label key={m} className="chip" style={{ cursor: "pointer", background: customModules.includes(m) ? "var(--accent-bg)" : "var(--surface-3)", color: customModules.includes(m) ? "var(--accent)" : "var(--text-secondary)" }}>
                          <input type="checkbox" style={{ display: "none" }} checked={customModules.includes(m)} onChange={() => toggleModule(m)} />
                          {m}
                        </label>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {error && <div className="alert-error">{error}</div>}
        <button className="btn-primary" disabled={starting || (bulkMode ? targetIds.length === 0 : !targetId)}>
          <Play style={{ width: 14, height: 14 }} /> {starting ? "Starting…" : "Start scan"}
        </button>
      </form>

      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold" style={{ color: "var(--text-primary)" }}>{scans.length} scan{scans.length !== 1 ? "s" : ""} in history</span>
          {scans.some((s) => s.status !== "running") && (
            <button onClick={() => setClearDialog(true)} className="text-xs font-medium flex items-center gap-1" style={{ color: "var(--danger)", background: "none", border: "none", cursor: "pointer" }}>
              <Trash2 style={{ width: 13, height: 13 }} /> Clear history
            </button>
          )}
        </div>

        {scans.length === 0 ? (
          <div className="card p-10 text-center">
            <Radar style={{ width: 30, height: 30, color: "var(--text-muted)", margin: "0 auto 10px", opacity: 0.6 }} />
            <p className="text-sm" style={{ color: "var(--text-muted)" }}>No scans yet - start one above.</p>
          </div>
        ) : (
          <div className="space-y-3">
            {scans.map((s) => (
              <ScanCard key={s.id} s={s} onCancel={cancelScan}
                onFindings={(sc) => navigate("/findings", { state: { scanId: sc.id } })}
                onDownload={download} onPush={openPushModal}
                menuOpen={menuForScan === s.id} setMenuOpen={(v) => setMenuForScan(v ? s.id : null)} />
            ))}
          </div>
        )}
      </div>

      {clearDialog && (
        <Modal title="Clear scan history?" onClose={() => !clearing && setClearDialog(false)} busy={clearing}
               footer={null}>
          <p className="text-sm mb-4" style={{ color: "var(--text-secondary)" }}>
            This removes all completed/failed scans. Running scans are not touched. Choose whether their findings should be deleted too.
          </p>
          <div className="flex flex-col gap-2">
            <button disabled={clearing} onClick={() => clearHistory(false)} className="btn-secondary w-full">Clear history, keep findings</button>
            <button disabled={clearing} onClick={() => clearHistory(true)} className="btn-danger w-full">Clear history and delete findings</button>
            <button disabled={clearing} onClick={() => setClearDialog(false)} className="btn-secondary w-full">Cancel</button>
          </div>
        </Modal>
      )}

      {pushModalScanId && (
        <Modal title="Push to DefectDojo" onClose={() => setPushModalScanId(null)}
               footer={<><button onClick={() => setPushModalScanId(null)} className="btn-secondary">Close</button><button onClick={submitPush} className="btn-primary">Push</button></>}>
          <div className="space-y-3">
            <input className="form-input" placeholder="DefectDojo URL" value={pushForm.defectdojo_url} onChange={(e) => setPushForm((f) => ({ ...f, defectdojo_url: e.target.value }))} />
            <input className="form-input" placeholder="API key" type="password" value={pushForm.api_key} onChange={(e) => setPushForm((f) => ({ ...f, api_key: e.target.value }))} />
            <input className="form-input" placeholder="Engagement ID" type="number" value={pushForm.engagement_id} onChange={(e) => setPushForm((f) => ({ ...f, engagement_id: e.target.value }))} />
            {pushMessage && <div className={pushMessage === "Pushed successfully." ? "alert-success" : "alert-error"}>{pushMessage}</div>}
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>Tip: set these once under Settings and they'll prefill here.</p>
          </div>
        </Modal>
      )}
    </div>
  );
}
