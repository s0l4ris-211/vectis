import React, { useEffect, useState } from "react";
import { ExternalLink } from "lucide-react";
import { api } from "../api";

export default function Compliance() {
  const [frameworks, setFrameworks] = useState(null);
  const [framework, setFramework] = useState("bb_ict");
  const [data, setData] = useState(null);

  useEffect(() => { api.dashboardComplianceFrameworks().then(setFrameworks); }, []);
  useEffect(() => { api.dashboardCompliance(framework).then(setData); }, [framework]);

  if (!data || !frameworks) return <p className="text-slate-500">Loading...</p>;

  const activeMeta = frameworks[framework];

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ink-900">Compliance</h1>
          <p className="text-sm text-slate-500 mt-1 max-w-2xl">
            Findings grouped by control area. This is a control-area-level cross-reference, not a
            certified legal/QSA assessment - verify exact clause numbers against the source document
            before citing in a formal audit.
          </p>
        </div>
        <select
          className="form-select" style={{ width: "auto", minWidth: 280 }}
          value={framework} onChange={(e) => setFramework(e.target.value)}
        >
          {Object.entries(frameworks).map(([key, meta]) => (
            <option key={key} value={key}>{meta.label}</option>
          ))}
        </select>
      </div>

      {activeMeta && (
        <a
          href={activeMeta.reference_url} target="_blank" rel="noreferrer"
          className="inline-flex items-center gap-1 text-sm text-violet-600 hover:underline"
        >
          Source document: {activeMeta.label} <ExternalLink className="w-3 h-3" />
        </a>
      )}

      <div className="space-y-4">
        {data.control_areas.map((area) => (
          <div key={area.control_area} className="card p-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h2 className="font-semibold text-ink-900">{area.control_area}</h2>
                <p className="text-xs text-slate-500 mt-0.5">{area.guideline_reference}</p>
                {area.note && <p className="text-xs text-slate-400 mt-1 max-w-xl">{area.note}</p>}
                {area.categories?.length > 0 && (
                  <p className="text-xs text-slate-400 mt-1 max-w-xl">
                    <span className="font-semibold">Mapped from:</span> {area.categories.join(" · ")}
                  </p>
                )}
              </div>
              <div className="text-right shrink-0">
                <div className="text-2xl font-bold">{area.total}</div>
                <div className="text-xs text-slate-500">total findings</div>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 mt-4">
              {Object.entries(area.by_severity).map(([sev, count]) => (
                <span key={sev} className={`sev-${sev} text-xs font-semibold uppercase px-2 py-1 rounded`}>
                  {sev}: {count}
                </span>
              ))}
              <span className="text-xs font-semibold uppercase px-2 py-1 rounded bg-red-50 text-red-700">
                Open: {area.open}
              </span>
            </div>
          </div>
        ))}
        {data.control_areas.length === 0 && (
          <p className="text-sm text-slate-500">No findings yet - run a scan to populate the compliance view.</p>
        )}
      </div>
    </div>
  );
}
