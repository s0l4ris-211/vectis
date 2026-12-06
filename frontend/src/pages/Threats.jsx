import React, { useEffect, useState, useMemo, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import { Flame, AlertTriangle, ShieldAlert, Network, Target as TargetIcon, Search, RefreshCw } from "lucide-react";
import { api } from "../api";
import { DonutChart, GroupedColumnChart, TrendChart, HBarStack, Legend } from "../components/charts.jsx";

const CRIT = "#ef4444";
const HIGH = "#f97316";
const SERIES = [{ name: "Critical", color: CRIT }, { name: "High", color: HIGH }];
const PAGE_SIZE = 10;

// Short labels keep the x-axis readable; the full name is in the tooltip.
const SHORT = {
  bola: "BOLA", broken_auth: "Broken Auth", excessive_data_exposure: "Data Exposure",
  mass_assignment: "Mass Assignment", business_logic_dos: "Logic DoS", rate_limiting: "Rate Limiting",
  bfla: "BFLA", ssrf: "SSRF", security_misconfig: "Misconfig", inventory: "Inventory",
  injection: "Injection", card_data_exposure: "Card Data", resource_consumption: "File Upload Size",
};

function ago(iso) {
  const d = new Date(iso);
  if (!iso || isNaN(d)) return "";
  const mins = Math.max(0, Math.round((Date.now() - d.getTime()) / 60000));
  if (mins < 60) return `${mins}m ago`;
  if (mins < 1440) return `${Math.round(mins / 60)}h ago`;
  return `${Math.round(mins / 1440)}d ago`;
}

function Kpi({ icon: Icon, color, value, label, hint }) {
  return (
    <div className="card" style={{ padding: "1.1rem 1.25rem", position: "relative", overflow: "hidden" }}>
      <div style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: 4, background: color }} />
      <div className="flex items-start justify-between">
        <div>
          <div style={{ fontSize: 30, fontWeight: 800, lineHeight: 1.1, color: "var(--text-primary)" }}>{value}</div>
          <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text-secondary)", marginTop: 4 }}>{label}</div>
          {hint && <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>{hint}</div>}
        </div>
        <div style={{ width: 38, height: 38, borderRadius: 10, display: "flex", alignItems: "center", justifyContent: "center", background: `${color}22` }}>
          <Icon style={{ width: 19, height: 19, color }} />
        </div>
      </div>
    </div>
  );
}

function Panel({ title, subtitle, right, children, className = "" }) {
  return (
    <div className={`card p-5 ${className}`}>
      <div className="flex items-start justify-between gap-3 mb-4">
        <div>
          <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>{title}</h2>
          {subtitle && <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>{subtitle}</p>}
        </div>
        {right}
      </div>
      {children}
    </div>
  );
}

export default function Threats() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState([]);
  const [targetId, setTargetId] = useState("");          // "" = all targets
  const [summary, setSummary] = useState(null);
  const [threats, setThreats] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [sevFilter, setSevFilter] = useState("all");     // all | Critical | High
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);

  useEffect(() => { api.listTargets().then(setTargets).catch(() => {}); }, []);

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const [s, t] = await Promise.all([api.threatsSummary(targetId), api.dashboardThreats(targetId)]);
      setSummary(s); setThreats(t); setPage(1);
    } catch (e) { setError(e.message || "Failed to load threats"); }
    finally { setLoading(false); }
  }, [targetId]);

  useEffect(() => { load(); }, [load]);

  const targetName = useMemo(() => Object.fromEntries(targets.map((t) => [t.id, t.name])), [targets]);

  const filtered = useMemo(() => {
    if (!threats) return [];
    const q = query.trim().toLowerCase();
    return threats.filter((t) =>
      (sevFilter === "all" || t.severity === sevFilter) &&
      (!q || `${t.title} ${t.endpoint} ${t.target_name} ${t.owasp_category}`.toLowerCase().includes(q)));
  }, [threats, sevFilter, query]);

  useEffect(() => { setPage(1); }, [sevFilter, query]);

  if (error) return <div className="alert-error">{error}</div>;
  if (!summary || !threats) return <p style={{ color: "var(--text-muted)" }}>Loading…</p>;

  const T = summary.totals;
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const cur = Math.min(page, pages);
  const rows = filtered.slice((cur - 1) * PAGE_SIZE, cur * PAGE_SIZE);
  const pct = (n) => (T.open_high_risk ? Math.round((n / T.open_high_risk) * 100) : 0);
  const trendTotal = summary.trend.reduce((s, p) => s + p.critical + p.high, 0);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between flex-wrap gap-4">
        <div>
          <h1 className="page-title">Threats</h1>
          <div className="mt-2 flex items-center gap-2 flex-wrap">
            <span className="text-xs bg-amber-50 text-amber-700 border border-amber-200 px-2 py-1 rounded font-medium">
              Scan-results based · Not live traffic monitoring
            </span>
            <span className="text-xs" style={{ color: "var(--text-muted)" }}>
              Open Critical/High findings — prioritise for remediation. See{" "}
              <a href="https://owasp.org/API-Security/editions/2023/en/0x00-header/" target="_blank" rel="noreferrer" className="underline">OWASP API Security Top 10</a>.
            </span>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <select className="form-select" style={{ width: "auto", minWidth: 190 }} value={targetId} onChange={(e) => setTargetId(e.target.value)} aria-label="Filter by target">
            <option value="">All targets</option>
            {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
          <button className="btn-secondary" onClick={load} disabled={loading} title="Reload">
            <RefreshCw style={{ width: 14, height: 14 }} className={loading ? "animate-spin" : ""} /> Refresh
          </button>
        </div>
      </div>

      {/* KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <Kpi icon={ShieldAlert} color="#8b5cf6" value={T.open_high_risk} label="Open high-risk findings"
             hint={T.open_high_risk ? `avg age ${T.avg_age_days}d · oldest ${T.oldest_days}d` : "nothing open"} />
        <Kpi icon={Flame} color={CRIT} value={T.critical} label="Critical" hint={`${pct(T.critical)}% of open high-risk`} />
        <Kpi icon={AlertTriangle} color={HIGH} value={T.high} label="High" hint={`${pct(T.high)}% of open high-risk`} />
        <Kpi icon={Network} color="#06b6d4" value={T.endpoints_affected} label="Affected endpoints" hint="distinct method + path per target" />
        <Kpi icon={TargetIcon} color="#10b981" value={T.targets_affected} label="Targets affected"
             hint={targets.length ? `of ${targets.length} registered` : ""} />
      </div>

      {T.open_high_risk === 0 ? (
        <div className="card p-10 text-center">
          <ShieldAlert style={{ width: 34, height: 34, color: "#10b981", margin: "0 auto 10px" }} />
          <p className="font-semibold" style={{ color: "var(--text-primary)" }}>All clear</p>
          <p className="text-sm mt-1" style={{ color: "var(--text-muted)" }}>No open Critical or High findings{targetId ? " for this target" : ""}.</p>
        </div>
      ) : (
        <>
          {/* Row: severity mix + category comparison */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            <Panel title="Severity mix" subtitle="Open high-risk findings">
              <div className="flex flex-col items-center gap-5 py-2">
                <DonutChart size={176} centerValue={T.open_high_risk} centerLabel="open"
                            segments={[{ label: "Critical", value: T.critical, color: CRIT }, { label: "High", value: T.high, color: HIGH }]} />
                <Legend items={[{ label: "Critical", color: CRIT, value: `${T.critical} (${pct(T.critical)}%)` }, { label: "High", color: HIGH, value: `${T.high} (${pct(T.high)}%)` }]} />
              </div>
            </Panel>

            <Panel className="xl:col-span-2" title="Threats by vulnerability type" subtitle="Critical vs High, per category"
                   right={<Legend items={SERIES.map((s) => ({ label: s.name, color: s.color }))} />}>
              <GroupedColumnChart yTitle="Findings" series={SERIES}
                groups={summary.by_category.map((c) => ({
                  key: c.module, label: SHORT[c.module] || c.name, values: [c.critical, c.high],
                  tooltip: `${c.name}\nCritical: ${c.critical} · High: ${c.high}`,
                }))} />
            </Panel>
          </div>

          {/* Row: trend */}
          <Panel title="New high-risk findings over time" subtitle={`Open Critical/High findings by discovery date, last ${summary.trend.length} days`}
                 right={<Legend items={SERIES.map((s) => ({ label: s.name, color: s.color }))} />}>
            {trendTotal === 0 ? (
              <p className="text-sm py-8 text-center" style={{ color: "var(--text-muted)" }}>
                No open high-risk findings were discovered in this period (older ones are still open).
              </p>
            ) : (
              <TrendChart series={SERIES}
                points={summary.trend.map((p) => ({
                  label: new Date(p.date + "T00:00:00").toLocaleDateString([], { month: "short", day: "numeric" }),
                  values: [p.critical, p.high],
                }))} />
            )}
          </Panel>

          {/* Row: targets + hotspots */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <Panel title="Most affected targets" subtitle="Open Critical + High per target"
                   right={<Legend items={SERIES.map((s) => ({ label: s.name, color: s.color }))} />}>
              <HBarStack rows={summary.by_target.map((t) => ({
                key: t.target_id, label: t.name || targetName[t.target_id] || "Unknown target", total: t.total,
                segments: [{ name: "Critical", value: t.critical, color: CRIT }, { name: "High", value: t.high, color: HIGH }],
                onClick: () => navigate(`/targets/${t.target_id}`),
              }))} />
            </Panel>

            <Panel title="Hotspot endpoints" subtitle="Endpoints carrying the most open high-risk findings"
                   right={<Legend items={SERIES.map((s) => ({ label: s.name, color: s.color }))} />}>
              <HBarStack labelWidth="46%" rows={summary.hotspots.map((h) => ({
                key: `${h.target_id}|${h.method}|${h.path}`, label: `${h.method} ${h.path}`, sub: h.target_name || targetName[h.target_id] || "",
                total: h.total, tooltip: `${h.method} ${h.path}\n${h.target_name || ""}`,
                segments: [{ name: "Critical", value: h.critical, color: CRIT }, { name: "High", value: h.high, color: HIGH }],
              }))} />
            </Panel>
          </div>
        </>
      )}

      {/* Findings table */}
      <div className="card overflow-hidden">
        <div className="flex items-center justify-between flex-wrap gap-3 p-4" style={{ borderBottom: "1px solid var(--border)" }}>
          <div>
            <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Open high-risk findings</h2>
            <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>
              {threats.length < T.open_high_risk ? `Latest ${threats.length} of ${T.open_high_risk}` : `${T.open_high_risk} total`}
              {filtered.length !== threats.length ? ` · ${filtered.length} match your filters` : ""}
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            {["all", "Critical", "High"].map((f) => (
              <button key={f} onClick={() => setSevFilter(f)} className={sevFilter === f ? "btn-primary" : "btn-secondary"}
                      style={{ padding: "0.3rem 0.8rem", fontSize: "0.75rem", textTransform: f === "all" ? "capitalize" : "none" }}>{f}</button>
            ))}
            <div style={{ position: "relative" }}>
              <Search style={{ position: "absolute", left: 10, top: 9, width: 14, height: 14, color: "var(--text-muted)" }} />
              <input className="form-input" style={{ width: 230, paddingLeft: 30 }} placeholder="Search finding, endpoint…" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr><th>Severity</th><th>Finding</th><th>Target</th><th>Endpoint</th><th>Category</th><th>Discovered</th></tr>
            </thead>
            <tbody>
              {rows.map((t) => (
                <tr key={t.finding_id}>
                  <td><span className={`sev-${t.severity}`}>{t.severity}</span></td>
                  <td style={{ color: "var(--text-primary)", fontWeight: 600, maxWidth: 380 }}>{t.title}</td>
                  <td>{t.target_name}</td>
                  <td className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>{t.endpoint}</td>
                  <td className="text-xs">{t.owasp_category}</td>
                  <td className="text-xs whitespace-nowrap">
                    {new Date(t.discovered_at).toLocaleDateString()}
                    <div style={{ color: "var(--text-muted)" }}>{ago(t.discovered_at)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {filtered.length === 0 && <p className="p-5 text-sm" style={{ color: "var(--text-muted)" }}>No findings match the current filters.</p>}
        </div>

        {filtered.length > PAGE_SIZE && (
          <div className="flex items-center justify-between px-4 py-3" style={{ borderTop: "1px solid var(--border)" }}>
            <span className="text-xs" style={{ color: "var(--text-muted)" }}>
              Showing {(cur - 1) * PAGE_SIZE + 1}–{Math.min(cur * PAGE_SIZE, filtered.length)} of {filtered.length}
            </span>
            <div className="flex items-center gap-1">
              <button className="btn-secondary" style={{ padding: "0.3rem 0.7rem", fontSize: "0.75rem" }} disabled={cur <= 1} onClick={() => setPage(cur - 1)}>‹ Prev</button>
              <span className="text-xs px-2" style={{ color: "var(--text-secondary)" }}>Page {cur} / {pages}</span>
              <button className="btn-secondary" style={{ padding: "0.3rem 0.7rem", fontSize: "0.75rem" }} disabled={cur >= pages} onClick={() => setPage(cur + 1)}>Next ›</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
