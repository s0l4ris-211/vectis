import React, { useEffect, useState, useCallback } from "react";
import { History, RefreshCw, Download, Search } from "lucide-react";
import { api } from "../api";

const STATUS_CHIP = { success: "chip-ok", denied: "chip-bad", failed: "chip-warn" };

const PAGE_SIZE = 10;

// Backend sends UTC timestamps; make sure the browser converts them to local time.
function fmtDate(dt) {
  if (!dt) return "-";
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(dt) ? dt : dt + "Z");
  return isNaN(d) ? dt : d.toLocaleString();
}

// 1 … 4 5 [6] 7 8 … 20
function pageList(current, total) {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
  const set = new Set([1, total, current, current - 1, current + 1]);
  if (current <= 3) { set.add(2); set.add(3); set.add(4); }
  if (current >= total - 2) { set.add(total - 1); set.add(total - 2); set.add(total - 3); }
  const nums = [...set].filter((n) => n >= 1 && n <= total).sort((a, b) => a - b);
  const out = [];
  nums.forEach((n, i) => { if (i && n - nums[i - 1] > 1) out.push("…"); out.push(n); });
  return out;
}

export default function AuditLog() {
  const [data, setData] = useState(null);          // { items, total, page, pages }
  const [error, setError] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const load = useCallback(async () => {
    setError(""); setLoading(true);
    try {
      const params = { page, page_size: PAGE_SIZE };
      if (actionFilter.trim()) params.action = actionFilter.trim();
      const res = await api.listAuditLogsPaged(params);
      setData(res);
      if (res.page !== page) setPage(res.page);   // server clamped an out-of-range page
    } catch (err) { setError(err.message); }
    finally { setLoading(false); }
  }, [page, actionFilter]);

  useEffect(() => { load(); }, [load]);

  async function exportExcel() {
    setExporting(true); setExportError("");
    try { await api.exportAuditLogs(actionFilter.trim()); }
    catch (err) { setExportError(err.message); }
    finally { setExporting(false); }
  }

  // Changing the filter always starts again from page 1.
  function onFilterChange(v) { setActionFilter(v); setPage(1); }

  if (error) {
    return (
      <div className="space-y-4">
        <h1 className="page-title">Audit Log</h1>
        <div className="alert-error">{error}</div>
        <p className="text-sm" style={{ color: "var(--text-muted)" }}>This page requires the <code>audit_log:read</code> permission (built-in admin role has it by default).</p>
      </div>
    );
  }
  if (!data) return <p style={{ color: "var(--text-muted)" }}>Loading…</p>;
  const logs = data.items;
  const from = data.total === 0 ? 0 : (data.page - 1) * PAGE_SIZE + 1;
  const to = Math.min(data.page * PAGE_SIZE, data.total);

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Audit Log</h1>
          <p className="page-subtitle">Every action taken on this platform, who did it, and from where.</p>
        </div>
        <div className="flex items-center gap-2">
          <div style={{ position: "relative" }}>
            <Search style={{ position: "absolute", left: 11, top: 11, width: 14, height: 14, color: "var(--text-muted)" }} />
            <input className="form-input" style={{ width: 240, paddingLeft: 32 }}
                   placeholder="Filter by action, e.g. scan.run"
                   value={actionFilter} onChange={(e) => onFilterChange(e.target.value)} />
          </div>
          <button className="btn-secondary" onClick={load} disabled={loading}>
            <RefreshCw style={{ width: 14, height: 14 }} className={loading ? "animate-spin" : ""} /> Refresh
          </button>
          <button className="btn-primary" onClick={exportExcel} disabled={exporting}
                  title="Downloads every entry matching the current filter, not just this page">
            <Download style={{ width: 14, height: 14 }} /> {exporting ? "Exporting…" : "Export Excel"}
          </button>
        </div>
      </div>

      {exportError && <div className="alert-error">{exportError}</div>}

      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th><th>Action</th><th>User</th><th>Status</th><th>IP Address</th><th>Date &amp; Time</th><th>Description</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="font-mono" style={{ color: "var(--text-muted)", fontSize: "0.75rem" }} title={l.id}>{l.id.slice(0, 8)}</td>
                  <td className="font-mono whitespace-nowrap" style={{ color: "var(--text-primary)", fontWeight: 600 }}>{l.action}</td>
                  <td className="whitespace-nowrap">{l.user_email || "system"}</td>
                  <td><span className={`chip ${STATUS_CHIP[l.status] || ""}`}>{l.status}</span></td>
                  <td className="font-mono whitespace-nowrap" style={{ fontSize: "0.75rem" }}>{l.ip_address || "-"}</td>
                  <td className="whitespace-nowrap" style={{ fontSize: "0.75rem" }}>{fmtDate(l.created_at)}</td>
                  <td style={{ fontSize: "0.75rem", maxWidth: 360 }}>
                    {l.resource_type && <span style={{ color: "var(--text-muted)" }}>{l.resource_type} {l.resource_id} · </span>}
                    {Object.keys(l.details || {}).length > 0 && (
                      <span className="font-mono">{JSON.stringify(l.details)}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {logs.length === 0 && (
          <div className="p-10 text-center">
            <History style={{ width: 26, height: 26, color: "var(--text-muted)", margin: "0 auto 8px", opacity: 0.6 }} />
            <p className="text-sm" style={{ color: "var(--text-muted)" }}>No audit log entries found.</p>
          </div>
        )}

        {data.total > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3" style={{ borderTop: "1px solid var(--border)" }}>
            <span className="text-xs" style={{ color: "var(--text-muted)" }}>
              Showing {from}–{to} of {data.total}
            </span>
            <div className="flex items-center gap-1">
              <button className="btn-secondary" style={{ padding: "0.3rem 0.7rem", fontSize: "0.75rem" }}
                      disabled={data.page <= 1} onClick={() => setPage(data.page - 1)}>‹ Prev</button>
              {pageList(data.page, data.pages).map((n, i) =>
                n === "…" ? (
                  <span key={`gap${i}`} className="px-1 text-xs" style={{ color: "var(--text-muted)" }}>…</span>
                ) : (
                  <button key={n} onClick={() => setPage(n)}
                          className={n === data.page ? "btn-primary" : "btn-secondary"}
                          style={{ padding: "0.3rem 0.65rem", fontSize: "0.75rem", minWidth: 32 }}
                          aria-current={n === data.page ? "page" : undefined}>{n}</button>
                )
              )}
              <button className="btn-secondary" style={{ padding: "0.3rem 0.7rem", fontSize: "0.75rem" }}
                      disabled={data.page >= data.pages} onClick={() => setPage(data.page + 1)}>Next ›</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
