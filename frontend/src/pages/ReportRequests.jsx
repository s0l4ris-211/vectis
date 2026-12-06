import React, { useEffect, useState, useCallback } from "react";
import { FileText, Mail, CheckCircle2, Clock } from "lucide-react";
import { api } from "../api";

const DEFAULT_COMMENT = "Report sent through email. Please check your email inbox.";

function fmt(dt) {
  if (!dt) return "-";
  const d = new Date(dt);
  return isNaN(d) ? dt : d.toLocaleString();
}

function RequestCard({ r, active, onOpen, onCancel, onClose, comment, setComment, saving }) {
  return (
    <div className="tg-card p-4" style={{ cursor: "default" }}>
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div className="flex items-start gap-3 min-w-0">
          <div style={{ width: 36, height: 36, borderRadius: 10, background: r.status === "open" ? "var(--warning-bg)" : "var(--success-bg)", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
            {r.status === "open" ? <Clock style={{ width: 16, height: 16, color: "var(--warning)" }} /> : <CheckCircle2 style={{ width: 16, height: 16, color: "var(--success)" }} />}
          </div>
          <div className="min-w-0">
            <div className="font-semibold tg-name">{r.requester_email}</div>
            <div className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>Requested {fmt(r.created_at)}</div>
            {r.closed_by && (
              <div className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>
                Closed by <b>{r.closed_by}</b> · {fmt(r.closed_at)}
              </div>
            )}
            {r.admin_comment && <p className="text-xs mt-2" style={{ color: "var(--text-secondary)", maxWidth: 520 }}>{r.admin_comment}</p>}
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <span className={`status-pill ${r.status === "open" ? "status-running" : "status-completed"}`}>{r.status}</span>
          {r.status === "open" && !active && (
            <button className="btn-primary" style={{ padding: "0.35rem 0.8rem", fontSize: "0.75rem" }} onClick={onOpen}>Close ticket</button>
          )}
        </div>
      </div>
      {active && (
        <div className="mt-4 pt-4" style={{ borderTop: "1px solid var(--border)" }}>
          <label className="form-label">Comment for {r.requester_email} (shown to them)</label>
          <textarea className="form-input" rows={2} maxLength={1000} value={comment} onChange={(e) => setComment(e.target.value)} />
          <div className="flex gap-2 mt-3">
            <button className="btn-primary" disabled={saving || !comment.trim()} onClick={onClose}>
              <Mail style={{ width: 13, height: 13 }} /> {saving ? "Closing…" : "Close ticket & notify"}
            </button>
            <button className="btn-secondary" disabled={saving} onClick={onCancel}>Cancel</button>
          </div>
        </div>
      )}
    </div>
  );
}

export default function ReportRequests() {
  const [rows, setRows] = useState(null);
  const [filter, setFilter] = useState("open");        // open | closed | all
  const [error, setError] = useState("");
  const [activeId, setActiveId] = useState(null);      // ticket currently being closed
  const [comment, setComment] = useState(DEFAULT_COMMENT);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setError("");
    try { setRows(await api.listReportRequests(filter === "all" ? "" : filter)); }
    catch (e) { setError(e.message); }
  }, [filter]);

  useEffect(() => { load(); }, [load]);

  async function closeTicket(id) {
    setSaving(true); setError("");
    try {
      await api.closeReportRequest(id, comment);
      setActiveId(null); setComment(DEFAULT_COMMENT);
      await load();
    } catch (e) { setError(e.message); }
    finally { setSaving(false); }
  }

  const openCount = (rows || []).filter((r) => r.status === "open").length;

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Report Requests</h1>
          <p className="page-subtitle max-w-2xl">
            Users who asked for a report. Send it to them (for example by email), then close the ticket with a
            comment. The requester is notified and the action is recorded in the audit log.
          </p>
        </div>
        <div className="flex gap-2">
          {["open", "closed", "all"].map((f) => (
            <button key={f} onClick={() => setFilter(f)} className={filter === f ? "btn-primary" : "btn-secondary"}
                    style={{ textTransform: "capitalize", padding: "0.4rem 0.9rem" }}>
              {f}{f === "open" && openCount > 0 ? ` (${openCount})` : ""}
            </button>
          ))}
        </div>
      </div>

      {error && <div className="alert-error">{error}</div>}

      {rows === null ? (
        <p style={{ color: "var(--text-muted)" }}>Loading…</p>
      ) : rows.length === 0 ? (
        <div className="card p-10 text-center">
          <FileText style={{ width: 28, height: 28, color: "var(--text-muted)", margin: "0 auto 10px", opacity: 0.6 }} />
          <p className="text-sm" style={{ color: "var(--text-muted)" }}>
            {filter === "open" ? "No open requests. You're all caught up." : "No requests found."}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {rows.map((r) => (
            <RequestCard key={r.id} r={r} active={activeId === r.id}
              onOpen={() => { setActiveId(r.id); setComment(DEFAULT_COMMENT); }}
              onCancel={() => setActiveId(null)}
              onClose={() => closeTicket(r.id)}
              comment={comment} setComment={setComment} saving={saving} />
          ))}
        </div>
      )}
    </div>
  );
}
