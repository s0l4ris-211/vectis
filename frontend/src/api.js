const API_BASE = "/api";

function getToken() {
  return localStorage.getItem("apisec_token");
}

export function setToken(token) {
  if (token) localStorage.setItem("apisec_token", token);
  else localStorage.removeItem("apisec_token");
}

export function isAuthed() {
  return !!getToken();
}

async function request(path, { method = "GET", body, isForm = false } = {}) {
  const headers = {};
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (!isForm && body) headers["Content-Type"] = "application/json";

  const resp = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: isForm ? body : body ? JSON.stringify(body) : undefined,
  });

  const contentType = resp.headers.get("content-type") || "";

  if (!resp.ok) {
    let detail = resp.statusText || "Request failed";
    if (contentType.includes("application/json")) {
      const errBody = await resp.json().catch(() => ({}));
      // FastAPI wraps errors as {"detail": "..."} — unwrap cleanly
      detail = errBody.detail || errBody.message || JSON.stringify(errBody);
    }

    if (resp.status === 401) {
      // Don't redirect if we're already on the login page (e.g. wrong password)
      if (!window.location.pathname.includes("/login")) {
        setToken(null);
        window.location.href = "/login";
      }
      throw new Error(detail === "Unauthorized" ? "Invalid email or password" : detail);
    }

    throw new Error(detail);
  }

  if (contentType.includes("application/json")) return resp.json();
  return resp;
}

export const api = {
  login: (email, password) => request("/auth/login", { method: "POST", body: { email, password } }),
  me: () => request("/auth/me"),
  listNotifications: () => request("/notifications"),
  markAllNotificationsRead: () => Promise.resolve(), // client-side only for now

  listTargets: () => request("/targets"),
  createTarget: (payload) => request("/targets", { method: "POST", body: payload }),
  getTarget: (id) => request(`/targets/${id}`),
  updateTarget: (id, payload) => request(`/targets/${id}`, { method: "PUT", body: payload }),
  deleteTarget: (id) => request(`/targets/${id}`, { method: "DELETE" }),
  testTarget: (id) => request(`/targets/${id}/test-connection`, { method: "POST" }),
  clearEndpoints: (id) => request(`/targets/${id}/endpoints`, { method: "DELETE" }),
  setTargetAuth: (id, payload) => request(`/targets/${id}/auth`, { method: "PUT", body: payload }),
  listEndpoints: (id) => request(`/targets/${id}/endpoints`),

  importSpecText: (target_id, spec_type, spec_content) =>
    request("/import/spec-text", { method: "POST", body: { target_id, spec_type, spec_content } }),
  importSpecUrl: (target_id, spec_type, url) =>
    request("/import/spec-url", { method: "POST", body: { target_id, spec_type, url } }),
  importSpecFile: (target_id, spec_type, file) => {
    const form = new FormData();
    form.append("target_id", target_id);
    form.append("spec_type", spec_type);
    form.append("file", file);
    return request("/import/spec-file", { method: "POST", body: form, isForm: true });
  },

  listScanModes: () => request("/scans/modes/available"),
  listModuleCategories: () => request("/scans/modules/categories"),
  createScan: (payload, mode) => request(`/scans?mode=${mode}`, { method: "POST", body: payload }),
  createBulkScan: (payload, mode) => request(`/scans/bulk?mode=${mode}`, { method: "POST", body: payload }),
  listScans: (target_id) => request(`/scans${target_id ? `?target_id=${target_id}` : ""}`),
  getScan: (id) => request(`/scans/${id}`),
  deleteScan: (id, keepFindings = false) => request(`/scans/${id}${keepFindings ? "?keep_findings=true" : ""}`, { method: "DELETE" }),
  cancelScan: (id) => request(`/scans/${id}/cancel`, { method: "POST" }),
  clearFindings: (scan_id) => request(`/findings${scan_id ? `?scan_id=${scan_id}` : ""}`, { method: "DELETE" }),

  listTestSuites: () => request("/test-suites"),
  createTestSuite: (payload) => request("/test-suites", { method: "POST", body: payload }),
  deleteTestSuite: (id) => request(`/test-suites/${id}`, { method: "DELETE" }),

  dashboardOverview: () => request("/dashboard/overview"),
  dashboardVulnerabilities: (targetId) =>
    request(`/dashboard/vulnerabilities${targetId ? `?target_id=${encodeURIComponent(targetId)}` : ""}`),
  requestReportAccess: () => request("/reports/request-access", { method: "POST" }),
  myReportRequests: () => request("/reports/requests/mine"),
  listReportRequests: (status = "") => request(`/reports/requests${status ? `?status=${status}` : ""}`),
  closeReportRequest: (id, comment) => request(`/reports/requests/${id}/close`, { method: "POST", body: { comment } }),
  // Excel download of the audit log (browser offset keeps times in the viewer's local zone)
  exportAuditLogs: async (action = "") => {
    const qs = new URLSearchParams({ tz_offset: String(new Date().getTimezoneOffset()) });
    if (action) qs.set("action", action);
    const resp = await fetch(`${API_BASE}/audit-logs/export?${qs}`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.detail || "Export failed");
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-log-${new Date().toISOString().slice(0, 10)}.xlsx`;
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
  },
  dashboardCompliance: (framework = "bb_ict") => request(`/dashboard/compliance?framework=${framework}`),
  dashboardComplianceFrameworks: () => request("/dashboard/compliance/frameworks"),
  dashboardThreats: (targetId) => request(`/dashboard/threats${targetId ? `?target_id=${encodeURIComponent(targetId)}` : ""}`),
  threatsSummary: (targetId) => request(`/dashboard/threats/summary${targetId ? `?target_id=${encodeURIComponent(targetId)}` : ""}`),

  getDefectDojoSettings: () => request("/integrations/defectdojo"),
  setDefectDojoSettings: (payload) => request("/integrations/defectdojo", { method: "PUT", body: payload }),
  testDefectDojoConnection: () => request("/integrations/defectdojo/test", { method: "POST" }),
  pushDefectDojoScan: (scan_id) => request(`/integrations/defectdojo/push/${scan_id}`, { method: "POST" }),

  getMe: () => request("/users/me"),
  listUsers: () => request("/users"),
  createUser: (payload) => request("/users", { method: "POST", body: payload }),
  updateUserRole: (id, payload) => request(`/users/${id}/role`, { method: "PATCH", body: payload }),
  deleteUser: (id) => request(`/users/${id}`, { method: "DELETE" }),

  listPermissions: () => request("/roles/permissions"),
  listRoles: () => request("/roles"),
  createRole: (payload) => request("/roles", { method: "POST", body: payload }),
  deleteRole: (id) => request(`/roles/${id}`, { method: "DELETE" }),

  listAuditLogsPaged: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/audit-logs/paged${qs ? `?${qs}` : ""}`);
  },
  listAuditLogs: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/audit-logs${qs ? `?${qs}` : ""}`);
  },

  listFindings: (scan_id) => request(`/findings${scan_id ? `?scan_id=${scan_id}` : ""}`),
  updateFinding: (id, payload) => request(`/findings/${id}`, { method: "PATCH", body: payload }),

  reportUrl: (scan_id, fmt) => `${API_BASE}/reports/${scan_id}/${fmt}`,
  pushDefectDojo: (scan_id, payload) => request(`/reports/${scan_id}/push-defectdojo`, { method: "POST", body: payload }),

  sendManual: (payload) => request("/manual/send", { method: "POST", body: payload }),
  manualHistory: (target_id) => request(`/manual/history${target_id ? `?target_id=${target_id}` : ""}`),
  deleteManualHistoryItem: (id) => request(`/manual/history/${id}`, { method: "DELETE" }),
  clearManualHistory: (target_id) => request(`/manual/history${target_id ? `?target_id=${target_id}` : ""}`, { method: "DELETE" }),
};
