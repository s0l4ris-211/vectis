import React, { useEffect, useState } from "react";
import { useParams, useNavigate, useLocation } from "react-router-dom";
import { api } from "../api";

const AUTH_TYPES = ["none", "api_key", "bearer_static", "cookie_static", "basic", "login_flow", "jwt_bearer", "oauth2_client_credentials"];

export default function TargetDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const [target, setTarget] = useState(null);
  const [endpoints, setEndpoints] = useState([]);
  const [authForm, setAuthForm] = useState({ auth_type: "none" });
  const [specType, setSpecType] = useState("openapi");
  const [specText, setSpecText] = useState("");
  const [specUrl, setSpecUrl] = useState("");
  const [file, setFile] = useState(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function load() {
    const t = await api.getTarget(id);
    setTarget(t);
    setAuthForm(t.auth_config || { auth_type: "none" });
    setEndpoints(await api.listEndpoints(id));
  }
  useEffect(() => { load(); }, [id]);

  // /targets/:id#auth or #import (from the Targets page menu) scrolls to that section.
  useEffect(() => {
    if (!location.hash) return;
    const t = setTimeout(() => document.getElementById(location.hash.slice(1))?.scrollIntoView({ behavior: "smooth", block: "start" }), 150);
    return () => clearTimeout(t);
  }, [location.hash, id]);

  async function saveAuth(e) {
    e.preventDefault();
    setError(""); setMessage("");
    try {
      await api.setTargetAuth(id, authForm);
      setMessage("Authentication configuration saved.");
    } catch (err) { setError(err.message); }
  }

  async function importFile(e) {
    e.preventDefault();
    setError(""); setMessage("");
    try {
      if (file) {
        await api.importSpecFile(id, specType, file);
      } else if (specUrl.trim()) {
        await api.importSpecUrl(id, specType, specUrl.trim());
      } else if (specText.trim()) {
        await api.importSpecText(id, specType, specText);
      } else {
        setError("Provide a file, a URL, or pasted spec content.");
        return;
      }
      setMessage("Import successful.");
      setFile(null); setSpecText(""); setSpecUrl("");
      load();
    } catch (err) { setError(err.message); }
  }

  if (!target) return <p className="text-slate-500">Loading...</p>;

  const field = (key, value) => setAuthForm((f) => ({ ...f, [key]: value }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-ink-900">{target.name}</h1>
        <p className="text-slate-500 text-sm">{target.base_url}</p>
      </div>

      {message && <div className="bg-green-50 text-green-700 text-sm rounded-lg px-3 py-2">{message}</div>}
      {error && <div className="bg-red-50 text-red-700 text-sm rounded-lg px-3 py-2">{error}</div>}

      <section id="auth" className="card p-5">
        <h2 className="font-semibold text-ink-900 mb-3">Authentication</h2>
        <form onSubmit={saveAuth} className="space-y-3">
          <div>
            <label className="block text-sm font-medium mb-1">Type</label>
            <select className="border border-border rounded-lg px-3 py-2" value={authForm.auth_type} onChange={(e) => field("auth_type", e.target.value)}>
              {AUTH_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>

          {authForm.auth_type === "api_key" && (
            <div className="grid grid-cols-3 gap-3">
              <Input label="Location" value={authForm.api_key_location || "header"} onChange={(v) => field("api_key_location", v)} />
              <Input label="Header/Param name" value={authForm.api_key_name || ""} onChange={(v) => field("api_key_name", v)} />
              <Input label="Value" value={authForm.api_key_value || ""} onChange={(v) => field("api_key_value", v)} secret />
            </div>
          )}

          {authForm.auth_type === "bearer_static" && (
            <Input label="Bearer token" value={authForm.static_token || ""} onChange={(v) => field("static_token", v)} secret />
          )}

          {authForm.auth_type === "cookie_static" && (
            <div className="grid grid-cols-2 gap-3">
              <Input label="Cookie name" value={authForm.cookie_name || ""} onChange={(v) => field("cookie_name", v)} />
              <Input label="Cookie value" value={authForm.static_token || ""} onChange={(v) => field("static_token", v)} secret />
            </div>
          )}

          {authForm.auth_type === "basic" && (
            <div className="grid grid-cols-2 gap-3">
              <Input label="Username" value={authForm.basic_username || ""} onChange={(v) => field("basic_username", v)} />
              <Input label="Password" value={authForm.basic_password || ""} onChange={(v) => field("basic_password", v)} secret />
            </div>
          )}

          {authForm.auth_type === "login_flow" && (
            <div className="grid grid-cols-2 gap-3">
              <Input label="Login URL" value={authForm.login_url || ""} onChange={(v) => field("login_url", v)} />
              <Input label="Method" value={authForm.login_method || "POST"} onChange={(v) => field("login_method", v)} />
              <Input label="Username" value={authForm.login_username || ""} onChange={(v) => field("login_username", v)} />
              <Input label="Password" value={authForm.login_password || ""} onChange={(v) => field("login_password", v)} secret />
              <Input label="Token extract path" value={authForm.token_extract_path || ""} onChange={(v) => field("token_extract_path", v)} />
              <Input label="Inject as (bearer/header/cookie)" value={authForm.token_inject_as || "bearer"} onChange={(v) => field("token_inject_as", v)} />
              <p className="col-span-2 text-xs" style={{ color: "var(--text-muted)" }}>
                Token extract path: a JSON key in the login response body (e.g. <code>access_token</code> or <code>data.token</code>),
                or <code>set-cookie</code> to read it from a cookie the login response sets, or <code>header:Name</code> to read it
                from a response header (e.g. <code>header:Authorization</code>). "Inject as" always decides where the extracted value
                is sent on later requests - independent of where it was extracted from, so a token read from a cookie can still be sent
                as a Bearer header (a very common split between a login cookie and an API's expected Authorization header).
              </p>
              <p className="col-span-2 text-xs" style={{ color: "var(--text-muted)", marginTop: -4 }}>
                Body template as JSON, using literal placeholders {"{{"}user{"}}"} and {"{{"}pass{"}}"}.
              </p>
              <JsonField value={authForm.login_body_template} onChange={(v) => field("login_body_template", v)} />
            </div>
          )}

          {authForm.auth_type === "jwt_bearer" && (
            <div className="grid grid-cols-2 gap-3">
              <Input label="Secret" value={authForm.jwt_secret || ""} onChange={(v) => field("jwt_secret", v)} secret />
              <Input label="Algorithm" value={authForm.jwt_algorithm || "HS256"} onChange={(v) => field("jwt_algorithm", v)} />
              <Input label="Inject header name" value={authForm.jwt_inject_header_name || "Authorization"} onChange={(v) => field("jwt_inject_header_name", v)} />
              <label className="text-sm flex items-center gap-2 pb-2">
                <input type="checkbox" checked={!!authForm.jwt_secret_base64} onChange={(e) => field("jwt_secret_base64", e.target.checked)} />
                Secret is Base64 encoded
              </label>
              <p className="col-span-2 text-xs text-slate-500">Payload as JSON (a fresh token is generated for every scan; exp/iat are added automatically).</p>
              <JsonField value={authForm.jwt_payload} onChange={(v) => field("jwt_payload", v)} />
            </div>
          )}

          {authForm.auth_type === "oauth2_client_credentials" && (
            <div className="grid grid-cols-2 gap-3">
              <Input label="Token URL" value={authForm.oauth2_token_url || ""} onChange={(v) => field("oauth2_token_url", v)} />
              <Input label="Header prefix" value={authForm.oauth2_header_prefix || "Bearer"} onChange={(v) => field("oauth2_header_prefix", v)} />
              <Input label="Client ID" value={authForm.oauth2_client_id || ""} onChange={(v) => field("oauth2_client_id", v)} />
              <Input label="Client secret" value={authForm.oauth2_client_secret || ""} onChange={(v) => field("oauth2_client_secret", v)} secret />
              <Input label="Scope (optional)" value={authForm.oauth2_scope || ""} onChange={(v) => field("oauth2_scope", v)} />
            </div>
          )}

          <button className="btn-primary">Save authentication</button>
        </form>
      </section>

      <section id="import" className="card p-5">
        <h2 className="font-semibold text-ink-900 mb-3">Import API definition</h2>
        <form onSubmit={importFile} className="space-y-3">
          <select className="border border-border rounded-lg px-3 py-2" value={specType} onChange={(e) => setSpecType(e.target.value)}>
            <option value="openapi">Swagger / OpenAPI (JSON or YAML)</option>
            <option value="postman">Postman Collection (JSON)</option>
          </select>

          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Option A - upload a file</label>
            <input type="file" accept=".json,.yaml,.yml" onChange={(e) => setFile(e.target.files[0])} />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Option B - fetch from a URL (e.g. a Swagger UI JSON endpoint)</label>
            <input className="w-full border border-border rounded-lg px-3 py-2 text-sm" placeholder="https://example.com/api/swagger.json"
              value={specUrl} onChange={(e) => setSpecUrl(e.target.value)} />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Option C - paste spec content directly</label>
            <textarea
              className="w-full border border-border rounded-lg px-3 py-2 text-sm font-mono" rows={4}
              placeholder="Paste OpenAPI or Postman collection JSON/YAML here"
              value={specText} onChange={(e) => setSpecText(e.target.value)}
            />
          </div>
          <button className="btn-primary">Import</button>
        </form>
      </section>

      <section className="card p-5">
        <div className="flex justify-between items-center mb-3">
          <h2 className="font-semibold text-ink-900">Endpoints ({endpoints.length})</h2>
          <div className="flex items-center gap-4">
            <button onClick={() => navigate(`/repeater?target=${id}`)} className="text-sm text-violet-600 font-medium">
              Open in Repeater →
            </button>
            <button onClick={() => navigate("/scans", { state: { targetId: id } })} className="text-sm text-violet-600 font-medium">
              Start a scan →
            </button>
          </div>
        </div>
        <div className="divide-y divide-border">
          {endpoints.map((e) => (
            <div key={e.id} className="py-2 flex items-center gap-3 text-sm">
              <span className="font-mono font-semibold w-16">{e.method}</span>
              <span className="flex-1">{e.path}</span>
              <span className="text-slate-400 text-xs">{e.source}</span>
            </div>
          ))}
          {endpoints.length === 0 && <p className="text-sm text-slate-500 py-2">No endpoints imported yet.</p>}
        </div>
      </section>
    </div>
  );
}

function JsonField({ value, onChange }) {
  const [text, setText] = useState(() => JSON.stringify(value || {}, null, 0));
  const [invalid, setInvalid] = useState(false);

  function handleChange(e) {
    const raw = e.target.value;
    setText(raw); // always reflect exactly what was typed, valid or not
    try {
      onChange(JSON.parse(raw));
      setInvalid(false);
    } catch {
      setInvalid(true); // keep typing allowed; just don't push invalid JSON up yet
    }
  }

  return (
    <div className="col-span-2">
      <textarea
        className={`w-full border rounded-lg px-3 py-2 text-sm font-mono ${invalid ? "border-red-400" : "border-border"}`}
        rows={2}
        value={text}
        onChange={handleChange}
      />
      {invalid && <p className="text-xs text-red-500 mt-1">Not valid JSON yet - last valid version is still saved.</p>}
    </div>
  );
}

function Input({ label, value, onChange, secret }) {
  return (
    <div>
      <label className="block text-sm font-medium mb-1">{label}</label>
      <input
        type={secret ? "password" : "text"}
        className="w-full border border-border rounded-lg px-3 py-2"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}
