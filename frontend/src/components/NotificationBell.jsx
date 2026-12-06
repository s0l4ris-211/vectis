import React, { useState, useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { Bell, ShieldAlert, Info, CheckCircle, FileDown } from "lucide-react";
import { api } from "../api";

function fmtTime(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  return isNaN(d) ? "" : d.toLocaleString([], { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
}

// "Cleared" marker is stored per signed-in user, so two people sharing one browser
// never hide each other's notifications.
const clearedKey = (email) => `notif_cleared_${email}`;

export function NotificationBell() {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [me, setMe] = useState(null);
  const [notifications, setNotifications] = useState([]);
  const [clearedAt, setClearedAt] = useState("");
  const ref = useRef(null);

  useEffect(() => {
    api.me?.().then((u) => {
      setMe(u);
      try { setClearedAt(localStorage.getItem(clearedKey(u.email)) || ""); } catch { /* ignore */ }
    }).catch(() => {});
  }, []);

  useEffect(() => {
    let alive = true;
    const load = () => api.listNotifications?.().then((n) => alive && setNotifications(n)).catch(() => {});
    load();
    const t = setInterval(load, 30000);   // pick up new tickets / report downloads / scans
    return () => { alive = false; clearInterval(t); };
  }, []);

  useEffect(() => {
    function handleClick(e) { if (ref.current && !ref.current.contains(e.target)) setOpen(false); }
    document.addEventListener("mousedown", handleClick);
    return () => document.removeEventListener("mousedown", handleClick);
  }, []);

  // Anything at or before the "cleared" time is gone; only newer events show up.
  const visible = me ? notifications.filter((n) => !clearedAt || (n.ts && n.ts > clearedAt)) : [];
  const ICON_MAP = { scan: ShieldAlert, info: Info, success: CheckCircle, report: FileDown };

  function clearAll() {
    const newest = notifications.reduce((m, n) => (n.ts > m ? n.ts : m), "");
    if (!newest || !me) return;
    try { localStorage.setItem(clearedKey(me.email), newest); } catch { /* ignore */ }
    setClearedAt(newest);
  }

  function openItem(n) {
    if (n.link) { setOpen(false); navigate(n.link); }
  }

  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((o) => !o)} className="icon-btn" aria-label="Notifications" title="Notifications">
        <Bell />
        {visible.length > 0 && <span className="notif-badge">{visible.length > 9 ? "9+" : visible.length}</span>}
      </button>

      {open && (
        <div
          className="absolute right-0 top-12 w-80 rounded-2xl overflow-hidden z-50 animate-slide-up"
          style={{ background: "var(--surface)", border: "1px solid var(--border)", boxShadow: "0 20px 60px rgba(0,0,0,0.18)" }}
        >
          <div className="flex items-center justify-between px-4 py-3" style={{ borderBottom: "1px solid var(--border)" }}>
            <span className="font-semibold text-sm" style={{ color: "var(--text-primary)" }}>Notifications</span>
            {visible.length > 0 && (
              <button className="text-xs font-medium" style={{ color: "var(--accent)", background: "none", border: "none", cursor: "pointer" }} onClick={clearAll}>
                Mark all read &amp; clear
              </button>
            )}
          </div>

          <div className="max-h-80 overflow-y-auto">
            {visible.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-10 px-4 text-center">
                <Bell style={{ width: 28, height: 28, color: "var(--text-muted)", marginBottom: 8, opacity: 0.4 }} />
                <p className="text-sm font-medium" style={{ color: "var(--text-secondary)" }}>You're all caught up</p>
                <p className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>
                  Scan completions, report requests, and alerts will appear here.
                </p>
              </div>
            ) : (
              visible.map((n) => {
                const Icon = ICON_MAP[n.type] || Info;
                return (
                  <div
                    key={n.id}
                    onClick={() => openItem(n)}
                    className="flex items-start gap-3 px-4 py-3 transition-colors"
                    style={{ borderBottom: "1px solid var(--border-subtle)", cursor: n.link ? "pointer" : "default" }}
                  >
                    <div className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 mt-0.5" style={{ background: "var(--accent-bg)" }}>
                      <Icon style={{ width: 13, height: 13, color: "var(--accent)" }} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-sm font-medium leading-snug" style={{ color: "var(--text-primary)" }}>{n.title}</p>
                      <p className="text-xs mt-0.5" style={{ color: "var(--text-muted)" }}>{n.message}</p>
                      <p className="text-xs mt-1" style={{ color: "var(--text-muted)", opacity: 0.7 }}>
                        {fmtTime(n.ts)}{n.link ? " · click to open" : ""}
                      </p>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
