import React, { useEffect, useState, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { ShieldAlert, Target as TargetIcon, Radar, ArrowRight, Activity, TrendingUp, Clock, FileText } from "lucide-react";
import { api } from "../api";

/* ── Inline SVG Pie Chart ────────────────────────────────────────────── */
function PieChart({ slices, size = 140, empty = false }) {
  const r = 52, cx = size / 2, cy = size / 2;
  let cumAngle = -Math.PI / 2;
  const total = slices.reduce((s, x) => s + x.value, 0) || 1;
  const displayTotal = empty ? 0 : total;
  const paths = slices.map(({ value, color, label }) => {
    const angle = (value / total) * 2 * Math.PI;
    const x1 = cx + r * Math.cos(cumAngle), y1 = cy + r * Math.sin(cumAngle);
    cumAngle += angle;
    const x2 = cx + r * Math.cos(cumAngle), y2 = cy + r * Math.sin(cumAngle);
    const large = angle > Math.PI ? 1 : 0;
    return { d: `M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2} Z`, color, label, value, pct: Math.round((value/total)*100) };
  });
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
      {paths.map((p, i) => <path key={i} d={p.d} fill={p.color} stroke="var(--surface)" strokeWidth="2"/>)}
      <circle cx={cx} cy={cy} r={r * 0.55} fill="var(--surface)"/>
      <text x={cx} y={cy - 6} textAnchor="middle" style={{ fontSize: 14, fontWeight: 700, fill: "var(--text-primary)" }}>{displayTotal}</text>
      <text x={cx} y={cy + 10} textAnchor="middle" style={{ fontSize: 9, fill: "var(--text-muted)" }}>TOTAL</text>
    </svg>
  );
}

/* ── Inline SVG Mini Line Chart ─────────────────────────────────────── */
function LineChart({ data = [], color = "#6d3ff0", height = 60, label = "" }) {
  if (!data.length) return <div style={{ height, display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-muted)", fontSize: 12 }}>No data</div>;
  if (data.length === 1) data = [data[0], data[0]];
  const w = 260, h = height, pad = 4;
  const maxV = Math.max(...data, 1);
  const pts = data.map((v, i) => {
    const x = pad + (i / Math.max(data.length - 1, 1)) * (w - pad * 2);
    const y = h - pad - (v / maxV) * (h - pad * 2);
    return `${x},${y}`;
  }).join(" ");
  const areaBottom = `${w - pad},${h} ${pad},${h}`;
  return (
    <svg width="100%" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none">
      <defs>
        <linearGradient id={`lg${label}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.25"/>
          <stop offset="100%" stopColor={color} stopOpacity="0.02"/>
        </linearGradient>
      </defs>
      <polygon points={`${pts} ${areaBottom}`} fill={`url(#lg${label})`}/>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round"/>
    </svg>
  );
}

/* ── Stat card ───────────────────────────────────────────────────────── */
function StatCard({ icon: Icon, label, value, sub, iconColor, iconBg, trend, sparkData }) {
  return (
    <div className="card p-5">
      <div className="flex items-start justify-between">
        <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ background: iconBg }}>
          <Icon style={{ width: 18, height: 18, color: iconColor }} />
        </div>
        {trend !== undefined && (
          <span className="text-xs font-semibold px-2 py-0.5 rounded-full"
            style={{ background: trend > 0 ? "var(--danger-bg)" : "var(--success-bg)", color: trend > 0 ? "var(--danger)" : "var(--success)" }}>
            {trend > 0 ? `+${trend}` : trend}
          </span>
        )}
      </div>
      <div className="mt-3">
        <div className="text-3xl font-bold" style={{ color: "var(--text-primary)", letterSpacing: "-0.04em", lineHeight: 1 }}>
          {value ?? <span style={{ color: "var(--text-muted)" }}>—</span>}
        </div>
        <div className="text-sm font-medium mt-1" style={{ color: "var(--text-secondary)" }}>{label}</div>
        {sub && <div className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>{sub}</div>}
      </div>
      {sparkData?.length > 1 && (
        <div className="mt-3 opacity-80">
          <LineChart data={sparkData} color={iconColor} height={36} label={label} />
        </div>
      )}
    </div>
  );
}

/* ── Vertical column chart (y-axis + gridlines, coloured bars, labels below) ── */
function niceTicks(maxVal, target = 4) {
  const raw = Math.max(maxVal, 1) / target;
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((m) => m * pow).find((x) => x >= raw) || pow * 10;
  const top = Math.max(step, Math.ceil(Math.max(maxVal, 1) / step) * step);
  const ticks = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(Math.round(v));
  return { ticks, top };
}

function ColumnChart({ items, yTitle, height = 220, onBarClick }) {
  const { ticks, top } = niceTicks(Math.max(...items.map((i) => i.value), 1));
  const AXIS_W = 52;                        // y-title + tick labels
  return (
    <div style={{ display: "flex", alignItems: "stretch" }}>
      {/* y-axis title */}
      <div style={{ width: 18, display: "flex", alignItems: "center", justifyContent: "center", paddingBottom: 44 }}>
        <span style={{ writingMode: "vertical-rl", transform: "rotate(180deg)", fontSize: 11, fontWeight: 600, color: "var(--text-secondary)", letterSpacing: "0.02em", whiteSpace: "nowrap" }}>{yTitle}</span>
      </div>

      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", height }}>
          {/* tick labels */}
          <div style={{ width: AXIS_W - 18, position: "relative" }}>
            {ticks.map((t) => (
              <span key={t} style={{ position: "absolute", right: 8, bottom: `${(t / top) * 100}%`, transform: "translateY(50%)", fontSize: 11, fontWeight: 600, color: "var(--text-muted)" }}>{t}</span>
            ))}
          </div>
          {/* plot area */}
          <div style={{ flex: 1, position: "relative", borderLeft: "1.5px solid var(--text-muted)", borderBottom: "1.5px solid var(--text-muted)" }}>
            {ticks.slice(1).map((t) => (
              <div key={t} style={{ position: "absolute", left: 0, right: 0, bottom: `${(t / top) * 100}%`, borderTop: "1px solid var(--border)" }} />
            ))}
            <div style={{ position: "absolute", inset: 0, display: "grid", gridTemplateColumns: `repeat(${items.length}, 1fr)`, alignItems: "end" }}>
              {items.map((it) => (
                <div key={it.key} title={it.tooltip || `${it.label}: ${it.value}`}
                     onClick={onBarClick ? () => onBarClick(it) : undefined}
                     style={{ height: "100%", display: "flex", flexDirection: "column", justifyContent: "flex-end", alignItems: "center", cursor: onBarClick ? "pointer" : "default" }}>
                  <span style={{ fontSize: 12, fontWeight: 700, color: "var(--text-primary)", marginBottom: 3 }}>{it.value}</span>
                  <div style={{ width: "58%", maxWidth: 64, height: `${(it.value / top) * 100}%`, minHeight: it.value > 0 ? 3 : 0, background: it.color, borderRadius: "5px 5px 0 0", transition: "height 0.4s ease" }} />
                </div>
              ))}
            </div>
          </div>
        </div>
        {/* x labels */}
        <div style={{ marginLeft: AXIS_W - 18, display: "grid", gridTemplateColumns: `repeat(${items.length}, 1fr)`, paddingTop: 8 }}>
          {items.map((it) => (
            <div key={it.key} title={it.tooltip || it.label}
                 style={{ textAlign: "center", fontSize: 12, lineHeight: 1.25, color: "var(--text-secondary)", padding: "0 3px", minHeight: 36, wordBreak: "break-word" }}>
              {it.label}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function ChartEmpty({ loading, text }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 text-center">
      {!loading && <ShieldAlert style={{ width: 26, height: 26, color: "var(--text-muted)", marginBottom: 6, opacity: 0.4 }} />}
      <p className="text-sm" style={{ color: "var(--text-muted)" }}>{loading ? "Loading…" : text}</p>
    </div>
  );
}

// Mid-tone hues that stay readable on both the light and dark theme.
const VULN_COLORS = {
  bola: "#8b5cf6", broken_auth: "#ef4444", excessive_data_exposure: "#f59e0b",
  mass_assignment: "#ec4899", business_logic_dos: "#14b8a6", rate_limiting: "#06b6d4",
  bfla: "#6366f1", ssrf: "#f97316", security_misconfig: "#3b82f6",
  inventory: "#84cc16", injection: "#e11d48", card_data_exposure: "#10b981", resource_consumption: "#a855f7",
};
const VULN_SHORT = {
  bola: "BOLA", broken_auth: "Broken Auth", excessive_data_exposure: "Data Exposure",
  mass_assignment: "Mass Assignment", business_logic_dos: "Logic DoS", rate_limiting: "Rate Limiting",
  bfla: "BFLA", ssrf: "SSRF", security_misconfig: "Misconfig",
  inventory: "Inventory", injection: "Injection", card_data_exposure: "Card Data", resource_consumption: "File Upload Size",
};
const TARGET_COLORS = ["#8b5cf6", "#3b82f6", "#14b8a6", "#f59e0b", "#ec4899", "#84cc16", "#06b6d4", "#f97316"];

const SEV_COLORS = { Critical: "#b91c1c", High: "#c2410c", Medium: "#b45309", Low: "#16a34a", Informational: "#2563eb" };
const SEV_KEYS   = ["Critical","High","Medium","Low","Informational"];

export default function Dashboard() {
  const [overview, setOverview] = useState(null);
  const [user, setUser] = useState(null);
  const [targets, setTargets] = useState([]);
  const [vulnTarget, setVulnTarget] = useState("");        // "" = all targets
  const [vulns, setVulns] = useState({ items: [] });
  const [vulnLoading, setVulnLoading] = useState(true);
  const [myRequests, setMyRequests] = useState([]);       // viewer's report tickets, newest first
  const [accessError, setAccessError] = useState("");
  const navigate = useNavigate();

  useEffect(() => {
    api.dashboardOverview().then(setOverview).catch(() => {});
    api.me?.().then(setUser).catch(() => {});
    api.listTargets().then(setTargets).catch(() => {});
    api.myReportRequests().then(setMyRequests).catch(() => {});
  }, []);

  // Re-query whenever the target filter changes; each target is aggregated on its own.
  useEffect(() => {
    let alive = true;
    setVulnLoading(true);
    api.dashboardVulnerabilities(vulnTarget)
      .then((v) => alive && setVulns(v))
      .catch(() => alive && setVulns({ items: [] }))
      .finally(() => alive && setVulnLoading(false));
    return () => { alive = false; };
  }, [vulnTarget]);

  async function requestAccess() {
    setAccessError("");
    try {
      await api.requestReportAccess();
      setMyRequests(await api.myReportRequests());
    } catch (e) { setAccessError(e.message || "Could not send request"); }
  }

  const o = overview;
  const isViewer = user?.role?.toLowerCase() === "viewer";

  const pieSlices = useMemo(() => {
    if (!o?.by_severity) return [];
    return SEV_KEYS.map(k => ({
      label: k,
      value: o.by_severity[k.toLowerCase()] ?? o.by_severity[k] ?? 0,
      color: SEV_COLORS[k],
    })).filter(s => s.value > 0);
  }, [o]);

  const scanSparkData = useMemo(() => {
    if (!o?.recent_scans) return [];
    return o.recent_scans.slice(0,10).map(s => s.findings_count || 0).reverse();
  }, [o]);

  if (isViewer) {
    return (
      <div className="space-y-6 animate-slide-up">
        <div><h1 className="page-title">Security Overview</h1><p className="page-subtitle">Executive summary — read-only view</p></div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <StatCard icon={ShieldAlert} label="Total Findings" value={o?.total_findings} sub="across all scans" iconColor="#6d3ff0" iconBg="var(--accent-bg)" />
          <StatCard icon={Activity}   label="Open Critical/High" value={o?.open_critical_high} sub="requiring attention" iconColor="#dc2626" iconBg="var(--danger-bg)" />
          <StatCard icon={TargetIcon} label="Targets Assessed" value={o?.total_targets} sub="registered APIs" iconColor="#d97706" iconBg="var(--warning-bg)" />
        </div>
        <div className="card p-6 text-center" style={{ background: "var(--surface)" }}>
          <FileText style={{ width: 32, height: 32, color: "var(--text-muted)", margin: "0 auto 12px" }} />
          <h2 className="font-semibold" style={{ color: "var(--text-primary)" }}>Executive Report Access</h2>
          <p className="text-sm mt-2 mb-4" style={{ color: "var(--text-muted)" }}>Request an executive report. An administrator will be notified and will send it to you by email.</p>
          {(() => {
            const latest = myRequests[0];
            const open = latest && latest.status === "open";
            return (
              <>
                {open && (
                  <div className="alert-info inline-block mb-3">
                    Request sent. An administrator has been notified and will email you the report.
                  </div>
                )}
                {latest && latest.status === "closed" && (
                  <div className="alert-success mb-3" style={{ maxWidth: 520, marginLeft: "auto", marginRight: "auto" }}>
                    <strong>Your last request was completed.</strong>
                    <div style={{ fontWeight: 400, marginTop: 2 }}>{latest.admin_comment}</div>
                  </div>
                )}
                {!open && (
                  <div>
                    <button className="btn-primary" onClick={requestAccess}>
                      <FileText style={{ width: 14, height: 14 }} /> {latest ? "Request Report Again" : "Request Report Access"}
                    </button>
                  </div>
                )}
              </>
            );
          })()}
          {accessError && <div className="alert-error mt-3 inline-block">{accessError}</div>}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-slide-up">
      <div className="flex items-start justify-between">
        <div><h1 className="page-title">Dashboard</h1><p className="page-subtitle">Security posture across all targets.</p></div>
        <button className="btn-primary" onClick={() => navigate("/scans")}>
          <Radar style={{ width: 14, height: 14 }} /> New Scan <ArrowRight style={{ width: 13, height: 13 }} />
        </button>
      </div>

      {/* KPI row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard icon={ShieldAlert} label="Total Findings"     value={o?.total_findings}     sub="all time"          iconColor="#6d3ff0" iconBg="var(--accent-bg)"  />
        <StatCard icon={Activity}   label="Open Critical/High" value={o?.open_critical_high} sub="needs attention"   iconColor="#dc2626" iconBg="var(--danger-bg)"  trend={o?.open_critical_high > 0 ? o.open_critical_high : undefined} />
        <StatCard icon={TargetIcon} label="Targets"            value={o?.total_targets}       sub="registered APIs"   iconColor="#d97706" iconBg="var(--warning-bg)" />
        <StatCard icon={Radar}      label="Scans Run"          value={o?.total_scans}         sub="total assessments" iconColor="#2563eb" iconBg="var(--info-bg)"    sparkData={scanSparkData} />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Pie chart */}
        <div className="card p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Findings by Severity</h2>
            <TrendingUp style={{ width: 15, height: 15, color: "var(--text-muted)" }} />
          </div>
          <div className="flex items-center gap-5">
            <PieChart slices={pieSlices.length ? pieSlices : [{value:1,color:"var(--border)",label:"None"}]} empty={!pieSlices.length} size={130} />
            <div className="space-y-2 flex-1">
              {SEV_KEYS.map(k => {
                const val = o?.by_severity?.[k.toLowerCase()] ?? o?.by_severity?.[k] ?? 0;
                const total = o?.total_findings || 1;
                return (
                  <div key={k} className="flex items-center gap-2">
                    <div className="w-2.5 h-2.5 rounded-sm shrink-0" style={{ background: SEV_COLORS[k] }} />
                    <span className="text-xs flex-1" style={{ color: "var(--text-secondary)" }}>{k}</span>
                    <span className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>{val}</span>
                    <span className="text-xs" style={{ color: "var(--text-muted)", minWidth: 32, textAlign: "right" }}>
                      {total > 0 ? Math.round((val/total)*100) : 0}%
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Top vulnerabilities */}
        <div className="card p-5 lg:col-span-2">
          <div className="flex items-start justify-between gap-3 mb-1">
            <div>
              <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Top Vulnerabilities</h2>
              <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>
                Vulnerability types ranked by the number of distinct endpoints they affect
              </p>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <select className="form-select" style={{ width: "auto", fontSize: "0.75rem", padding: "0.3rem 2rem 0.3rem 0.6rem" }}
                      value={vulnTarget} onChange={(e) => setVulnTarget(e.target.value)} aria-label="Filter by target">
                <option value="">All targets</option>
                {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
              <button className="text-xs font-medium" style={{ color: "var(--accent)", background: "none", border: "none", cursor: "pointer" }} onClick={() => navigate("/findings")}>View all →</button>
            </div>
          </div>
          <div className="mt-4">
            {vulnLoading || !(vulns.items || []).length ? (
              <ChartEmpty loading={vulnLoading} text="No vulnerabilities found yet for this selection." />
            ) : (
              <ColumnChart
                yTitle="Affected endpoints"
                items={vulns.items.map((v) => ({
                  key: v.module,
                  label: VULN_SHORT[v.module] || v.name,
                  value: v.endpoints || v.findings,
                  color: VULN_COLORS[v.module] || "#94a3b8",
                  tooltip: `${v.name}\n${v.endpoints} endpoint(s) · ${v.findings} finding(s) · highest: ${v.highest_severity}`,
                }))}
              />
            )}
          </div>
        </div>
      </div>

      {/* Most affected targets */}
      {o?.top_targets?.length > 0 && (
        <div className="card p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Most Affected Targets</h2>
              <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>Total findings per target</p>
            </div>
            <button className="text-xs font-medium" style={{ color: "var(--accent)", background: "none", border: "none", cursor: "pointer" }} onClick={() => navigate("/targets")}>Manage →</button>
          </div>
          <ColumnChart
            yTitle="Findings"
            height={200}
            onBarClick={(it) => navigate(`/targets/${it.key}`)}
            items={o.top_targets.slice(0, 8).map((t, i) => ({
              key: t.target_id,
              label: t.target_name,
              value: t.finding_count,
              color: TARGET_COLORS[i % TARGET_COLORS.length],
              tooltip: `${t.target_name}\n${t.base_url}\n${t.finding_count} finding(s)`,
            }))}
          />
        </div>
      )}
    </div>
  );
}
