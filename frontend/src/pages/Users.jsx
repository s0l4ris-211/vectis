import React, { useEffect, useState } from "react";
import { UserPlus, Trash2, Users as UsersIcon, ShieldCheck, Shield, Eye } from "lucide-react";
import { api } from "../api";
import { Modal } from "../components/Modal.jsx";

const BUILTIN_ROLES = ["admin", "tester", "viewer", "custom"];
const ROLE_STYLE = {
  admin: { icon: ShieldCheck, color: "var(--accent)", bg: "var(--accent-bg)" },
  tester: { icon: Shield, color: "var(--info)", bg: "var(--info-bg)" },
  viewer: { icon: Eye, color: "var(--text-muted)", bg: "var(--surface-3)" },
  custom: { icon: Shield, color: "var(--warning)", bg: "var(--warning-bg)" },
};

export default function Users() {
  const [me, setMe] = useState(null);
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [permissions, setPermissions] = useState([]);

  const [newUser, setNewUser] = useState({ email: "", password: "", role: "tester", custom_role_id: "" });
  const [newRole, setNewRole] = useState({ name: "", description: "", permissions: [] });
  const [error, setError] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(null); // { kind: "user"|"role", id, label }

  async function load() {
    try {
      const [meRes, u, r, p] = await Promise.all([
        api.getMe(), api.listUsers(), api.listRoles(), api.listPermissions(),
      ]);
      setMe(meRes); setUsers(u); setRoles(r); setPermissions(p.permissions);
    } catch (err) {
      setError(err.message); // e.g. 403 for non-admins
    }
  }
  useEffect(() => { load(); }, []);

  async function createUser(e) {
    e.preventDefault();
    setError("");
    try {
      await api.createUser({ ...newUser, custom_role_id: newUser.role === "custom" ? newUser.custom_role_id : null });
      setNewUser({ email: "", password: "", role: "tester", custom_role_id: "" });
      load();
    } catch (err) { setError(err.message); }
  }

  async function changeRole(userId, role, custom_role_id) {
    setError("");
    try {
      await api.updateUserRole(userId, { role, custom_role_id: role === "custom" ? custom_role_id : null });
      load();
    } catch (err) { setError(err.message); }
  }

  async function confirmDeletion() {
    const { kind, id } = confirmDelete;
    setConfirmDelete(null);
    try {
      if (kind === "user") await api.deleteUser(id); else await api.deleteRole(id);
      load();
    } catch (err) { setError(err.message); }
  }

  function togglePermission(p) {
    setNewRole((r) => ({
      ...r,
      permissions: r.permissions.includes(p) ? r.permissions.filter((x) => x !== p) : [...r.permissions, p],
    }));
  }

  async function createRole(e) {
    e.preventDefault();
    setError("");
    try {
      await api.createRole(newRole);
      setNewRole({ name: "", description: "", permissions: [] });
      load();
    } catch (err) { setError(err.message); }
  }

  if (error && !me) {
    return (
      <div className="space-y-4">
        <h1 className="page-title">Users & Roles</h1>
        <div className="alert-error">{error}</div>
        <p className="text-sm" style={{ color: "var(--text-muted)" }}>This page requires the <code>users:manage</code> permission (built-in admin role has it by default).</p>
      </div>
    );
  }
  if (!me) return <p style={{ color: "var(--text-muted)" }}>Loading…</p>;

  return (
    <div className="space-y-8">
      <div>
        <h1 className="page-title">Users & Roles</h1>
        <p className="page-subtitle">Manage who can access this platform, and what they can do.</p>
      </div>
      {error && <div className="alert-error">{error}</div>}

      <section className="space-y-3">
        <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Users</h2>
        <form onSubmit={createUser} className="card p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <div>
              <label className="form-label">Email</label>
              <input className="form-input" placeholder="name@company.com" type="email"
                name="new-user-email" autoComplete="off" data-lpignore="true" data-1p-ignore
                value={newUser.email} onChange={(e) => setNewUser((u) => ({ ...u, email: e.target.value }))} required />
            </div>
            <div>
              <label className="form-label">Password</label>
              <input className="form-input" placeholder="••••••••" type="password"
                name="new-user-password" autoComplete="new-password" data-lpignore="true" data-1p-ignore
                value={newUser.password} onChange={(e) => setNewUser((u) => ({ ...u, password: e.target.value }))} required />
            </div>
            <div>
              <label className="form-label">Role</label>
              <select className="form-select" value={newUser.role} onChange={(e) => setNewUser((u) => ({ ...u, role: e.target.value }))}>
                {BUILTIN_ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
            </div>
            {newUser.role === "custom" && (
              <div>
                <label className="form-label">Custom role</label>
                <select className="form-select" value={newUser.custom_role_id} onChange={(e) => setNewUser((u) => ({ ...u, custom_role_id: e.target.value }))}>
                  <option value="">Select custom role</option>
                  {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select>
              </div>
            )}
          </div>
          <button className="btn-primary"><UserPlus style={{ width: 14, height: 14 }} /> Add user</button>
        </form>

        {users.length === 0 ? (
          <div className="card p-10 text-center"><UsersIcon style={{ width: 26, height: 26, color: "var(--text-muted)", margin: "0 auto 8px", opacity: 0.6 }} /><p className="text-sm" style={{ color: "var(--text-muted)" }}>No users yet.</p></div>
        ) : (
          <div className="card divide-y" style={{ borderColor: "var(--border)" }}>
            {users.map((u) => {
              const style = ROLE_STYLE[u.role] || ROLE_STYLE.custom;
              const Icon = style.icon;
              return (
                <div key={u.id} className="p-4 flex items-center justify-between flex-wrap gap-3" style={{ borderColor: "var(--border)" }}>
                  <div className="flex items-center gap-3 min-w-0">
                    <div style={{ width: 36, height: 36, borderRadius: 10, background: style.bg, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, fontWeight: 800, fontSize: 14, color: style.color }}>
                      {u.email.charAt(0).toUpperCase()}
                    </div>
                    <div className="min-w-0">
                      <div className="font-medium truncate" style={{ color: "var(--text-primary)" }}>{u.email}</div>
                      <div className="flex items-center gap-1.5 text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>
                        <Icon style={{ width: 11, height: 11, color: style.color }} /> {u.permissions.length} permission(s)
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <select className="form-select" style={{ width: "auto", padding: "0.35rem 2rem 0.35rem 0.6rem", fontSize: "0.78rem" }} value={u.role}
                      onChange={(e) => changeRole(u.id, e.target.value, u.custom_role_id)}>
                      {BUILTIN_ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                    </select>
                    {u.role === "custom" && (
                      <select className="form-select" style={{ width: "auto", padding: "0.35rem 2rem 0.35rem 0.6rem", fontSize: "0.78rem" }} value={u.custom_role_id || ""}
                        onChange={(e) => changeRole(u.id, "custom", e.target.value)}>
                        <option value="">Select custom role</option>
                        {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                      </select>
                    )}
                    <button className="menu-btn" aria-label="Delete user" onClick={() => setConfirmDelete({ kind: "user", id: u.id, label: u.email })}>
                      <Trash2 style={{ width: 14, height: 14, color: "var(--danger)" }} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h2 className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Custom Roles</h2>
        <form onSubmit={createRole} className="card p-5 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="form-label">Name</label>
              <input className="form-input" placeholder="e.g. Compliance Reviewer"
                value={newRole.name} onChange={(e) => setNewRole((r) => ({ ...r, name: e.target.value }))} required />
            </div>
            <div>
              <label className="form-label">Description <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>(optional)</span></label>
              <input className="form-input" value={newRole.description} onChange={(e) => setNewRole((r) => ({ ...r, description: e.target.value }))} />
            </div>
          </div>
          <div>
            <label className="form-label">Permissions {newRole.permissions.length > 0 && <span style={{ fontWeight: 400, color: "var(--text-muted)" }}>({newRole.permissions.length} selected)</span>}</label>
            <div className="flex flex-wrap gap-1.5">
              {permissions.map((p) => (
                <label key={p} className="chip" style={{ cursor: "pointer", background: newRole.permissions.includes(p) ? "var(--accent-bg)" : "var(--surface-3)", color: newRole.permissions.includes(p) ? "var(--accent)" : "var(--text-secondary)" }}>
                  <input type="checkbox" style={{ display: "none" }} checked={newRole.permissions.includes(p)} onChange={() => togglePermission(p)} />
                  {p}
                </label>
              ))}
            </div>
          </div>
          <button className="btn-primary">Save role</button>
        </form>

        {roles.length === 0 ? (
          <div className="card p-10 text-center"><Shield style={{ width: 26, height: 26, color: "var(--text-muted)", margin: "0 auto 8px", opacity: 0.6 }} /><p className="text-sm" style={{ color: "var(--text-muted)" }}>No custom roles yet.</p></div>
        ) : (
          <div className="grid gap-4" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))" }}>
            {roles.map((r) => (
              <div key={r.id} className="tg-card p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-semibold tg-name">{r.name}</div>
                    {r.description && <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>{r.description}</p>}
                  </div>
                  <button className="menu-btn" aria-label="Delete role" onClick={() => setConfirmDelete({ kind: "role", id: r.id, label: r.name })}>
                    <Trash2 style={{ width: 14, height: 14, color: "var(--danger)" }} />
                  </button>
                </div>
                <div className="flex flex-wrap gap-1.5 mt-3">
                  {r.permissions.map((p) => <span key={p} className="chip chip-info">{p}</span>)}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {confirmDelete && (
        <Modal title={`Delete ${confirmDelete.kind === "user" ? "user" : "role"}?`} onClose={() => setConfirmDelete(null)}
               footer={<><button className="btn-secondary" onClick={() => setConfirmDelete(null)}>Cancel</button><button className="btn-danger" onClick={confirmDeletion}>Delete</button></>}>
          <p className="text-sm" style={{ color: "var(--text-secondary)" }}>
            Delete <b style={{ color: "var(--text-primary)" }}>{confirmDelete.label}</b>? This cannot be undone.
            {confirmDelete.kind === "role" && " Any users assigned this role will lose its permissions."}
          </p>
        </Modal>
      )}
    </div>
  );
}
