import React, { useEffect, useState } from "react";
import { ListChecks, Trash2, Plus, Copy } from "lucide-react";
import { api } from "../api";

function SuiteCard({ s, onDelete, onDuplicate }) {
  return (
    <div className="tg-card p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="font-semibold tg-name">{s.name}</div>
          {s.description && <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>{s.description}</p>}
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <button className="menu-btn" title="Duplicate as a starting point" onClick={() => onDuplicate(s)}><Copy style={{ width: 14, height: 14 }} /></button>
          <button className="menu-btn" title="Delete" onClick={() => onDelete(s)}><Trash2 style={{ width: 14, height: 14, color: "var(--danger)" }} /></button>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5 mt-3">
        {s.modules.map((m) => <span key={m} className="chip chip-info">{m}</span>)}
      </div>
    </div>
  );
}

export default function TestSuites() {
  const [suites, setSuites] = useState([]);
  const [categories, setCategories] = useState({});
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [selected, setSelected] = useState([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  async function load() {
    setError("");
    const [s, c] = await Promise.allSettled([api.listTestSuites(), api.listModuleCategories()]);
    if (s.status === "fulfilled") setSuites(s.value); else setError(s.reason?.message || "Failed to load test suites");
    if (c.status === "fulfilled") setCategories(c.value); else setError(c.reason?.message || "Failed to load categories");
  }
  useEffect(() => { load(); }, []);

  function toggleModule(m) {
    setSelected((prev) => prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]);
  }
  function toggleCategory(modules) {
    const allSelected = modules.every((m) => selected.includes(m));
    setSelected((prev) => allSelected ? prev.filter((m) => !modules.includes(m)) : Array.from(new Set([...prev, ...modules])));
  }
  function duplicate(s) {
    setName(`${s.name} (copy)`); setDescription(s.description || ""); setSelected([...s.modules]);
    setMessage(""); setError("");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function handleCreate(e) {
    e.preventDefault();
    setError(""); setMessage("");
    if (!name.trim()) { setError("Name is required."); return; }
    if (selected.length === 0) { setError("Select at least one test."); return; }
    try {
      await api.createTestSuite({ name, description, modules: selected });
      setName(""); setDescription(""); setSelected([]);
      setMessage("Test suite saved.");
      load();
    } catch (err) { setError(err.message); }
  }

  async function handleDelete(s) {
    setError(""); setMessage("");
    if (!window.confirm(`Delete "${s.name}"? This cannot be undone.`)) return;
    try {
      await api.deleteTestSuite(s.id);
      setMessage(`"${s.name}" deleted.`);
      load();
    } catch (err) {
      setError(err.message || "Delete failed - you may not have the required permission (test_suites:write).");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Test Suites</h1>
        <p className="page-subtitle">Save a reusable, named set of tests - pick it when starting a scan instead of choosing modules from scratch each time.</p>
      </div>

      {message && <div className="alert-success">{message}</div>}
      {error && <div className="alert-error">{error}</div>}

      <form onSubmit={handleCreate} className="card p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="form-label">Name</label>
            <input className="form-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Pre-release sweep" required />
          </div>
          <div>
            <label className="form-label">Description <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>(optional)</span></label>
            <input className="form-input" value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
        </div>
        <div>
          <label className="form-label">Tests by category {selected.length > 0 && <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>({selected.length} selected)</span>}</label>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {Object.entries(categories).map(([category, modules]) => {
              const allSelected = modules.length > 0 && modules.every((m) => selected.includes(m));
              return (
                <div key={category} className="card" style={{ padding: "0.75rem" }}>
                  <label className="flex items-center gap-2 font-medium text-sm mb-2 cursor-pointer" style={{ color: "var(--text-primary)" }}>
                    <input type="checkbox" checked={allSelected} onChange={() => toggleCategory(modules)} />
                    {category}
                    <span className="text-xs font-normal" style={{ color: "var(--text-muted)" }}>({modules.filter((m) => selected.includes(m)).length}/{modules.length})</span>
                  </label>
                  <div className="flex flex-wrap gap-1.5 pl-1">
                    {modules.map((m) => (
                      <label key={m} className="chip" style={{ cursor: "pointer", background: selected.includes(m) ? "var(--accent-bg)" : "var(--surface-3)", color: selected.includes(m) ? "var(--accent)" : "var(--text-secondary)" }}>
                        <input type="checkbox" style={{ display: "none" }} checked={selected.includes(m)} onChange={() => toggleModule(m)} />
                        {m}
                      </label>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
        <button className="btn-primary"><Plus style={{ width: 14, height: 14 }} /> Save test suite</button>
      </form>

      {suites.length === 0 ? (
        <div className="card p-10 text-center">
          <ListChecks style={{ width: 30, height: 30, color: "var(--text-muted)", margin: "0 auto 10px", opacity: 0.6 }} />
          <p className="text-sm" style={{ color: "var(--text-muted)" }}>No test suites yet - save one above.</p>
        </div>
      ) : (
        <div className="grid gap-4" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))" }}>
          {suites.map((s) => <SuiteCard key={s.id} s={s} onDelete={handleDelete} onDuplicate={duplicate} />)}
        </div>
      )}
    </div>
  );
}
