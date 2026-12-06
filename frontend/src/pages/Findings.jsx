import React, { useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { Trash2, Send } from "lucide-react";
import { api } from "../api";

const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];

export default function Findings() {
  const location = useLocation();
  const navigate = useNavigate();
  const [sendError, setSendError] = useState("");
  const [scanId, setScanId] = useState(location.state?.scanId || "");
  const [severity, setSeverity] = useState("");
  const [findings, setFindings] = useState([]);
  const [expanded, setExpanded] = useState(null);

  async function load() {
    const all = await api.listFindings(scanId || undefined);
    setFindings(severity ? all.filter((f) => f.severity === severity) : all);
  }
  useEffect(() => { load(); }, [scanId, severity]);

  // Opens the finding's endpoint in the Repeater (with the scanner's evidence shown for reference).
  async function sendToRepeater(f) {
    setSendError("");
    try {
      const scan = await api.getScan(f.scan_id);   // works for archived scans too
      navigate("/repeater", { state: { repeaterFrom: {
        targetId: scan.target_id, method: f.endpoint_method, path: f.endpoint_path,
        title: f.title, evidence: f.evidence_request || "",
      } } });
    } catch (err) { setSendError(err.message || "Could not open the Repeater for this finding."); }
  }

  async function setStatus(id, status) {
    await api.updateFinding(id, { status });
    load();
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-ink-900">Findings</h1>
        {findings.length > 0 && (
          <button
            onClick={async () => {
              const msg = scanId
                ? `Delete all findings for scan ${scanId.slice(0,8)}...?`
                : "Delete ALL findings from every scan? This cannot be undone.";
              if (!window.confirm(msg)) return;
              await api.clearFindings(scanId || undefined);
              load();
            }}
            className="flex items-center gap-1 text-xs text-red-600 hover:underline"
          >
            <Trash2 className="w-3 h-3" />
            {scanId ? "Clear scan findings" : "Clear all findings"}
          </button>
        )}
      </div>

      {sendError && <div className="alert-error">{sendError}</div>}

      <div className="flex gap-3">
        <input
          className="border border-border rounded-lg px-3 py-2 text-sm flex-1"
          placeholder="Filter by scan ID (leave blank for all scans)"
          value={scanId} onChange={(e) => setScanId(e.target.value)}
        />
        <select className="border border-border rounded-lg px-3 py-2 text-sm" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      <div className="space-y-3">
        {findings.map((f) => (
          <div key={f.id} className="card overflow-hidden">
            <div
              className="p-4 cursor-pointer flex items-center gap-3"
              onClick={() => setExpanded(expanded === f.id ? null : f.id)}
            >
              <span className={`sev-${f.severity} text-xs font-bold uppercase px-2 py-1 rounded`}>{f.severity}</span>
              <div className="flex-1">
                <div className="font-medium text-ink-900">{f.title}</div>
                <div className="text-xs text-slate-500">{f.endpoint_method} {f.endpoint_path} · {f.owasp_category}</div>
              </div>
              {f.endpoint_path && (
                <button className="btn-secondary" style={{ padding: "0.3rem 0.7rem", fontSize: "0.75rem" }}
                        onClick={(e) => { e.stopPropagation(); sendToRepeater(f); }} title="Open this endpoint in the Repeater to test it manually">
                  <Send style={{ width: 12, height: 12 }} /> Repeater
                </button>
              )}
              <select
                className="text-xs border rounded px-2 py-1"
                value={f.status}
                onClick={(e) => e.stopPropagation()}
                onChange={(e) => setStatus(f.id, e.target.value)}
              >
                <option value="open">Open</option>
                <option value="accepted_risk">Accepted risk</option>
                <option value="false_positive">False positive</option>
                <option value="fixed">Fixed</option>
              </select>
            </div>
            {expanded === f.id && (
              <div className="border-t p-4 text-sm space-y-3">
                <p><b>Description:</b> {f.description}</p>
                <p><b>Impact:</b> {f.impact}</p>
                <p><b>Remediation:</b> {f.remediation}</p>
                {f.cvss_score && <p><b>CVSS:</b> {f.cvss_score}</p>}
                {f.references?.length > 0 && (
                  <div>
                    <b>References:</b>
                    <ul className="list-disc pl-5">
                      {f.references.map((r) => <li key={r}><a className="text-violet-600 underline" href={r}>{r}</a></li>)}
                    </ul>
                  </div>
                )}
                <details>
                  <summary className="cursor-pointer font-medium">Evidence</summary>
                  <pre className="bg-slate-900 text-slate-100 text-xs p-3 rounded mt-2 overflow-x-auto">{f.evidence_request}</pre>
                  <pre className="bg-slate-900 text-slate-100 text-xs p-3 rounded mt-2 overflow-x-auto">{f.evidence_response}</pre>
                </details>
              </div>
            )}
          </div>
        ))}
        {findings.length === 0 && <p className="text-sm text-slate-500">No findings match the current filters.</p>}
      </div>
    </div>
  );
}
