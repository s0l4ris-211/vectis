import React, { useEffect } from "react";
import { X } from "lucide-react";

export function Modal({ title, onClose, children, footer, busy, maxWidth }) {
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape" && !busy) onClose(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose, busy]);
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal-card animate-slide-up" style={maxWidth ? { maxWidth } : undefined} role="dialog" aria-modal="true" aria-label={title}>
        <div className="flex items-center justify-between px-5 pt-5 pb-3">
          <h3 className="font-semibold" style={{ color: "var(--text-primary)" }}>{title}</h3>
          <button className="menu-btn" onClick={onClose} disabled={busy} aria-label="Close"><X style={{ width: 16, height: 16 }} /></button>
        </div>
        <div className="px-5 pb-4">{children}</div>
        {footer && <div className="flex justify-end gap-2 px-5 py-4" style={{ borderTop: "1px solid var(--border)" }}>{footer}</div>}
      </div>
    </div>
  );
}
