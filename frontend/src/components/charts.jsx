import React, { useEffect, useRef, useState } from "react";

/* Small dependency-free chart kit (SVG + CSS). Every colour that is not a data
   colour comes from the theme variables, so charts follow light/dark mode. */

export function niceTicks(maxVal, target = 4) {
  const raw = Math.max(maxVal, 1) / target;
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((m) => m * pow).find((x) => x >= raw) || pow * 10;
  const top = Math.max(step, Math.ceil(Math.max(maxVal, 1) / step) * step);
  const ticks = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(Math.round(v));
  return { ticks, top };
}

export function Legend({ items }) {
  return (
    <div style={{ display: "flex", gap: 14, flexWrap: "wrap" }}>
      {items.map((it) => (
        <span key={it.label} style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--text-secondary)" }}>
          <span style={{ width: 10, height: 10, borderRadius: 3, background: it.color }} />
          {it.label}
          {it.value !== undefined && <strong style={{ color: "var(--text-primary)" }}>{it.value}</strong>}
        </span>
      ))}
    </div>
  );
}

/* ── Donut ─────────────────────────────────────────────────────────────── */
export function DonutChart({ segments, size = 168, thickness = 20, centerValue, centerLabel }) {
  const r = (size - thickness) / 2;
  const c = 2 * Math.PI * r;
  const total = segments.reduce((s, x) => s + x.value, 0);
  let offset = 0;
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={centerLabel}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--border)" strokeWidth={thickness} />
      {total > 0 && segments.map((seg) => {
        const len = (seg.value / total) * c;
        const el = (
          <circle key={seg.label} cx={size / 2} cy={size / 2} r={r} fill="none" stroke={seg.color} strokeWidth={thickness}
                  strokeDasharray={`${Math.max(len - 2, 0)} ${c - Math.max(len - 2, 0)}`} strokeDashoffset={-offset}
                  transform={`rotate(-90 ${size / 2} ${size / 2})`} strokeLinecap="butt">
            <title>{`${seg.label}: ${seg.value}`}</title>
          </circle>
        );
        offset += len;
        return el;
      })}
      <text x="50%" y="48%" textAnchor="middle" style={{ fontSize: size * 0.2, fontWeight: 800, fill: "var(--text-primary)" }}>{centerValue}</text>
      <text x="50%" y="48%" dy={size * 0.13} textAnchor="middle" style={{ fontSize: 10, fontWeight: 600, letterSpacing: "0.08em", fill: "var(--text-muted)", textTransform: "uppercase" }}>{centerLabel}</text>
    </svg>
  );
}

/* ── Grouped columns (several series side by side per category) ─────────── */
export function GroupedColumnChart({ groups, series, yTitle, height = 230 }) {
  const { ticks, top } = niceTicks(Math.max(...groups.flatMap((g) => g.values), 1));
  return (
    <div style={{ display: "flex" }}>
      <div style={{ width: 16, display: "flex", alignItems: "center", justifyContent: "center", paddingBottom: 44 }}>
        <span style={{ writingMode: "vertical-rl", transform: "rotate(180deg)", fontSize: 11, fontWeight: 600, color: "var(--text-secondary)", whiteSpace: "nowrap" }}>{yTitle}</span>
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", height }}>
          <div style={{ width: 30, position: "relative" }}>
            {ticks.map((t) => (
              <span key={t} style={{ position: "absolute", right: 8, bottom: `${(t / top) * 100}%`, transform: "translateY(50%)", fontSize: 11, fontWeight: 600, color: "var(--text-muted)" }}>{t}</span>
            ))}
          </div>
          <div style={{ flex: 1, position: "relative", borderLeft: "1.5px solid var(--text-muted)", borderBottom: "1.5px solid var(--text-muted)" }}>
            {ticks.slice(1).map((t) => (
              <div key={t} style={{ position: "absolute", left: 0, right: 0, bottom: `${(t / top) * 100}%`, borderTop: "1px dashed var(--border)" }} />
            ))}
            <div style={{ position: "absolute", inset: 0, display: "grid", gridTemplateColumns: `repeat(${groups.length}, 1fr)` }}>
              {groups.map((g) => (
                <div key={g.key} title={g.tooltip || g.label}
                     style={{ height: "100%", display: "flex", alignItems: "flex-end", justifyContent: "center", gap: 5, padding: "0 6px" }}>
                  {g.values.map((v, i) => (
                    <div key={i} style={{ flex: 1, maxWidth: 30, height: "100%", display: "flex", flexDirection: "column", justifyContent: "flex-end", alignItems: "center" }}>
                      <span style={{ fontSize: 11, fontWeight: 700, color: v ? "var(--text-primary)" : "var(--text-muted)", marginBottom: 3 }}>{v}</span>
                      <div style={{ width: "100%", height: `${(v / top) * 100}%`, minHeight: v > 0 ? 3 : 0, background: series[i].color, borderRadius: "4px 4px 0 0", transition: "height .4s ease" }} />
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </div>
        </div>
        <div style={{ marginLeft: 30, display: "grid", gridTemplateColumns: `repeat(${groups.length}, 1fr)`, paddingTop: 8 }}>
          {groups.map((g) => (
            <div key={g.key} title={g.tooltip || g.label} style={{ textAlign: "center", fontSize: 12, lineHeight: 1.25, color: "var(--text-secondary)", padding: "0 3px", minHeight: 34, wordBreak: "break-word" }}>{g.label}</div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ── Trend (area + line, several series) ───────────────────────────────── */
export function TrendChart({ points, series, height = 230 }) {
  // Draw at the real pixel width so text and markers keep their size instead of being scaled with the viewBox.
  const wrapRef = useRef(null);
  const [width, setWidth] = useState(640);
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return undefined;
    const measure = () => setWidth(Math.max(320, Math.round(el.clientWidth)));
    measure();
    if (typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const W = width, H = height, L = 34, R = 10, T = 12, B = 28;
  const maxV = Math.max(...points.flatMap((p) => p.values), 1);
  const { ticks, top } = niceTicks(maxV);
  const x = (i) => L + (points.length === 1 ? (W - L - R) / 2 : (i / (points.length - 1)) * (W - L - R));
  const y = (v) => T + (1 - v / top) * (H - T - B);
  const every = Math.ceil(points.length / 7);
  return (
    <div ref={wrapRef} style={{ width: "100%" }}>
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{ display: "block" }} role="img" aria-label="Trend">
      <defs>
        {series.map((s, i) => (
          <linearGradient key={i} id={`trend-grad-${i}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={s.color} stopOpacity="0.35" />
            <stop offset="100%" stopColor={s.color} stopOpacity="0" />
          </linearGradient>
        ))}
      </defs>
      {ticks.map((t) => (
        <g key={t}>
          <line x1={L} x2={W - R} y1={y(t)} y2={y(t)} stroke="var(--border)" strokeDasharray={t === 0 ? "0" : "3 4"} />
          <text x={L - 8} y={y(t)} dy="0.32em" textAnchor="end" style={{ fontSize: 11, fontWeight: 600, fill: "var(--text-muted)" }}>{t}</text>
        </g>
      ))}
      {series.map((s, si) => {
        const pts = points.map((p, i) => [x(i), y(p.values[si])]);
        const line = pts.map(([px, py]) => `${px},${py}`).join(" ");
        const area = `${L},${y(0)} ${line} ${x(points.length - 1)},${y(0)}`;
        return (
          <g key={s.name}>
            <polygon points={area} fill={`url(#trend-grad-${si})`} />
            <polyline points={line} fill="none" stroke={s.color} strokeWidth="2.4" strokeLinejoin="round" strokeLinecap="round" />
            {pts.map(([px, py], i) => points[i].values[si] > 0 && (
              <circle key={i} cx={px} cy={py} r="3.6" fill="var(--surface)" stroke={s.color} strokeWidth="2">
                <title>{`${points[i].label} · ${s.name}: ${points[i].values[si]}`}</title>
              </circle>
            ))}
          </g>
        );
      })}
      {points.map((p, i) => i % every === 0 && (
        <text key={i} x={x(i)} y={H - 8} textAnchor="middle" style={{ fontSize: 11, fill: "var(--text-muted)" }}>{p.label}</text>
      ))}
    </svg>
    </div>
  );
}

/* ── Horizontal stacked bars (ranked list) ─────────────────────────────── */
export function HBarStack({ rows, labelWidth = "34%" }) {
  const max = Math.max(...rows.map((r) => r.total), 1);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {rows.map((r) => (
        <div key={r.key} title={r.tooltip || r.label} onClick={r.onClick} style={{ display: "flex", alignItems: "center", gap: 12, cursor: r.onClick ? "pointer" : "default" }}>
          <div style={{ width: labelWidth, minWidth: 0 }}>
            <div style={{ fontSize: 13, fontWeight: 600, color: "var(--text-primary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.label}</div>
            {r.sub && <div style={{ fontSize: 11, color: "var(--text-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.sub}</div>}
          </div>
          <div style={{ flex: 1, height: 12, borderRadius: 9999, background: "var(--border-subtle)", overflow: "hidden", display: "flex" }}>
            {r.segments.map((s) => s.value > 0 && (
              <div key={s.name} title={`${s.name}: ${s.value}`} style={{ width: `${(s.value / max) * 100}%`, background: s.color, transition: "width .4s ease" }} />
            ))}
          </div>
          <div style={{ width: 34, textAlign: "right", fontSize: 13, fontWeight: 700, color: "var(--text-primary)" }}>{r.total}</div>
        </div>
      ))}
    </div>
  );
}
