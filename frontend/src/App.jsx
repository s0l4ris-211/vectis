import React, { useState, useEffect } from "react";
import { Routes, Route, Navigate, NavLink, useNavigate, useLocation } from "react-router-dom";
import {
  LayoutDashboard, Target as TargetIcon, Radar, ShieldAlert,
  ListChecks, ScrollText, Send, Settings as SettingsIcon, LogOut,
  Flame, Users as UsersIcon, History, ChevronRight, Sun, Moon, FileText,
} from "lucide-react";
import { isAuthed, setToken, api } from "./api";
import { ThemeProvider, useTheme } from "./components/ThemeProvider";
import { NotificationBell } from "./components/NotificationBell";
import { SessionGuard } from "./components/SessionGuard";
import { VectisLogo, PRODUCT_NAME } from "./components/Logo";

import Login from "./pages/Login.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Targets from "./pages/Targets.jsx";
import TargetDetail from "./pages/TargetDetail.jsx";
import Scans from "./pages/Scans.jsx";
import TestSuites from "./pages/TestSuites.jsx";
import Findings from "./pages/Findings.jsx";
import Compliance from "./pages/Compliance.jsx";
import Threats from "./pages/Threats.jsx";
import Repeater from "./pages/Repeater.jsx";
import Users from "./pages/Users.jsx";
import AuditLog from "./pages/AuditLog.jsx";
import ReportRequests from "./pages/ReportRequests.jsx";
import SettingsPage from "./pages/Settings.jsx";

function RequireAuth({ children }) {
  if (!isAuthed()) return <Navigate to="/login" replace />;
  return children;
}

// Nav groups — each item has a minRole array so we can hide items by role
const NAV_GROUPS = [
  {
    label: "Overview",
    items: [
      { to: "/dashboard",  label: "Dashboard",   icon: LayoutDashboard, roles: ["admin","tester","viewer"] },
      { to: "/threats",    label: "Threats",      icon: Flame,           roles: ["admin","tester"] },
      { to: "/compliance", label: "Compliance",   icon: ScrollText,      roles: ["admin","tester"] },
    ],
  },
  {
    label: "Testing",
    roles: ["admin","tester"],  // hide entire group from viewer
    items: [
      { to: "/targets",     label: "Targets",     icon: TargetIcon,  roles: ["admin","tester"] },
      { to: "/scans",       label: "Scans",        icon: Radar,       roles: ["admin","tester"] },
      { to: "/test-suites", label: "Test Suites",  icon: ListChecks,  roles: ["admin","tester"] },
      { to: "/findings",    label: "Findings",     icon: ShieldAlert, roles: ["admin","tester"] },
      { to: "/repeater",    label: "Repeater",     icon: Send,        roles: ["admin","tester"] },
    ],
  },
  {
    label: "Administration",
    roles: ["admin"],  // tester and viewer never see this group
    items: [
      { to: "/users",     label: "Users & Roles", icon: UsersIcon,     roles: ["admin"] },
      { to: "/report-requests", label: "Report Requests", icon: FileText,   roles: ["admin"] },
      { to: "/audit-log", label: "Audit Log",      icon: History,       roles: ["admin"] },
      { to: "/settings",  label: "Settings",       icon: SettingsIcon,  roles: ["admin"] },
    ],
  },
];

function canSee(itemRoles, userRole) {
  if (!itemRoles) return true;
  if (!userRole) return false;
  return itemRoles.includes(userRole);
}

function ThemeToggle() {
  const { theme, toggle } = useTheme();
  return (
    <button onClick={toggle} className="icon-btn" aria-label="Toggle theme" title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}>
      {theme === "dark" ? <Sun /> : <Moon />}
    </button>
  );
}

function Shell({ children }) {
  const navigate = useNavigate();
  const location = useLocation();
  const [user, setUser] = useState(null);

  useEffect(() => {
    api.me?.().then(setUser).catch(() => {});
  }, []);

  const userRole = user?.role?.toLowerCase() || "";
  const pageName = NAV_GROUPS.flatMap(g => g.items)
    .find(i => location.pathname.startsWith(i.to))?.label || "";

  const initials = user?.email ? user.email.slice(0,2).toUpperCase() : "?";

  return (
    <div className="min-h-screen flex" style={{ background: "var(--bg)" }}>
      <SessionGuard />

      {/* Sidebar */}
      <aside
        className="w-64 shrink-0 flex flex-col"
        style={{
          background: "var(--sidebar-bg)",
          borderRight: "1px solid rgba(255,255,255,0.06)",
          position: "sticky", top: 0, height: "100vh", overflowY: "auto",
        }}
      >
        {/* Logo */}
        <div className="px-5 pt-6 pb-5">
          <div className="flex items-center gap-2.5">
            <VectisLogo size={30} />
            <div>
              <div className="font-bold text-white text-sm tracking-tight">{PRODUCT_NAME}</div>
              <div style={{ color: "rgba(255,255,255,0.35)", fontSize: 10, marginTop: 1 }}>API Security Platform</div>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav className="flex-1 px-3 pb-4 space-y-5">
          {NAV_GROUPS.filter(g => !g.roles || canSee(g.roles, userRole)).map(group => {
            const visibleItems = group.items.filter(i => canSee(i.roles, userRole));
            if (visibleItems.length === 0) return null;
            return (
              <div key={group.label}>
                <div className="px-2 mb-1.5" style={{ color: "rgba(255,255,255,0.25)", fontSize: 10, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.1em" }}>
                  {group.label}
                </div>
                <div className="space-y-0.5">
                  {visibleItems.map(({ to, label, icon: Icon }) => (
                    <NavLink key={to} to={to} className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
                      <Icon style={{ width: 15, height: 15, flexShrink: 0 }} />
                      <span>{label}</span>
                    </NavLink>
                  ))}
                </div>
              </div>
            );
          })}
        </nav>

        {/* User */}
        <div className="px-3 py-4" style={{ borderTop: "1px solid rgba(255,255,255,0.07)" }}>
          <div className="flex items-center gap-2.5 px-2 py-2 mb-1 rounded-lg" style={{ background: "rgba(255,255,255,0.04)" }}>
            <div className="w-7 h-7 rounded-full flex items-center justify-center shrink-0" style={{ background: "linear-gradient(135deg,#6d3ff0,#9b84ff)", color: "#fff", fontSize: 11, fontWeight: 700 }}>
              {initials}
            </div>
            <div className="flex-1 min-w-0">
              <div className="text-xs font-medium truncate" style={{ color: "rgba(255,255,255,0.85)" }}>{user?.email || "—"}</div>
              <div className="text-xs capitalize" style={{ color: "rgba(255,255,255,0.4)", fontSize: 10 }}>{userRole || "—"}</div>
            </div>
          </div>
          <button className="nav-item w-full" onClick={() => { setToken(null); navigate("/login"); }}>
            <LogOut style={{ width: 15, height: 15 }} /><span>Sign out</span>
          </button>
        </div>
      </aside>

      {/* Main */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 flex items-center justify-between px-8 shrink-0" style={{ background: "var(--surface)", borderBottom: "1px solid var(--border)", boxShadow: "0 1px 3px rgba(0,0,0,0.04)" }}>
          <div className="flex items-center gap-1.5">
            <span style={{ color: "var(--text-muted)", fontSize: 12 }}>{PRODUCT_NAME}</span>
            {pageName && (
              <>
                <ChevronRight style={{ width: 14, height: 14, color: "var(--border)" }} />
                <span className="font-medium" style={{ color: "var(--text-primary)", fontSize: 13 }}>{pageName}</span>
              </>
            )}
          </div>
          <div className="flex items-center gap-2">
            <ThemeToggle />
            <NotificationBell />
          </div>
        </header>

        <main className="flex-1 p-8 overflow-auto">
          <div className="max-w-7xl mx-auto animate-fade-in">{children}</div>
        </main>

        {/* Footer */}
        <footer className="px-8 py-3 text-xs flex items-center justify-between" style={{ borderTop: "1px solid var(--border)", color: "var(--text-muted)" }}>
          <span>© {new Date().getFullYear()} {PRODUCT_NAME} · API Security Platform</span>
          <span style={{ opacity: 0.5 }}>All data stays on your infrastructure</span>
        </footer>
      </div>
    </div>
  );
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/dashboard"   element={<RequireAuth><Shell><Dashboard /></Shell></RequireAuth>} />
      <Route path="/targets"     element={<RequireAuth><Shell><Targets /></Shell></RequireAuth>} />
      <Route path="/targets/:id" element={<RequireAuth><Shell><TargetDetail /></Shell></RequireAuth>} />
      <Route path="/scans"       element={<RequireAuth><Shell><Scans /></Shell></RequireAuth>} />
      <Route path="/test-suites" element={<RequireAuth><Shell><TestSuites /></Shell></RequireAuth>} />
      <Route path="/findings"    element={<RequireAuth><Shell><Findings /></Shell></RequireAuth>} />
      <Route path="/threats"     element={<RequireAuth><Shell><Threats /></Shell></RequireAuth>} />
      <Route path="/compliance"  element={<RequireAuth><Shell><Compliance /></Shell></RequireAuth>} />
      <Route path="/repeater"    element={<RequireAuth><Shell><Repeater /></Shell></RequireAuth>} />
      <Route path="/users"       element={<RequireAuth><Shell><Users /></Shell></RequireAuth>} />
      <Route path="/audit-log"   element={<RequireAuth><Shell><AuditLog /></Shell></RequireAuth>} />
      <Route path="/report-requests" element={<RequireAuth><Shell><ReportRequests /></Shell></RequireAuth>} />
      <Route path="/settings"    element={<RequireAuth><Shell><SettingsPage /></Shell></RequireAuth>} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <AppRoutes />
    </ThemeProvider>
  );
}
