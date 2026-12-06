import { useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { setToken, isAuthed } from "../api";

const TIMEOUT_MS = 20 * 60 * 1000; // 20 minutes

export function SessionGuard() {
  const navigate = useNavigate();
  const timerRef = useRef(null);

  function resetTimer() {
    clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => {
      if (isAuthed()) {
        setToken(null);
        navigate("/login?reason=timeout");
      }
    }, TIMEOUT_MS);
  }

  useEffect(() => {
    if (!isAuthed()) return;
    const events = ["mousemove", "keydown", "click", "scroll", "touchstart"];
    events.forEach(e => window.addEventListener(e, resetTimer, { passive: true }));
    resetTimer();
    return () => {
      events.forEach(e => window.removeEventListener(e, resetTimer));
      clearTimeout(timerRef.current);
    };
  }, []);

  return null;
}
