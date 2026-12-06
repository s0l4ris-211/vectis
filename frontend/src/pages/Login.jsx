import React, { useState, useEffect } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ArrowRight, Eye, EyeOff, Lock, Mail, Zap, Shield, BarChart3, AlertCircle } from "lucide-react";
import { api, setToken, isAuthed } from "../api";
import { VectisLogo, PRODUCT_NAME } from "../components/Logo";

const FEATURES = [
  { icon: Shield,     title: "OWASP API Top 10",   desc: "Full coverage including BOLA, injection, JWT attacks, SSRF" },
  { icon: Zap,        title: "Deep JWT Analysis",   desc: "alg:none forgery, weak secrets, kid path traversal, expiry" },
  { icon: BarChart3,  title: "Compliance Mapping",  desc: "Bangladesh Bank ICT v4.0 & PCI DSS v4.0 cross-reference" },
];

function FieldError({ msg }) {
  if (!msg) return null;
  return (
    <div className="flex items-center gap-1.5 mt-1.5 animate-fade-in">
      <AlertCircle style={{ width: 12, height: 12, color: "var(--danger)", flexShrink: 0 }} />
      <span style={{ color: "var(--danger)", fontSize: 12 }}>{msg}</span>
    </div>
  );
}

export default function Login() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [email, setEmail]       = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw]     = useState(false);
  const [loading, setLoading]   = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [globalError, setGlobalError] = useState("");
  const [rateLimited, setRateLimited] = useState(false);

  const sessionExpired = params.get("reason") === "timeout";

  useEffect(() => { if (isAuthed()) navigate("/dashboard", { replace: true }); }, []);

  function validate() {
    const errs = {};
    if (!email.trim())               errs.email = "Email address is required.";
    else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) errs.email = "Enter a valid email address.";
    if (!password)                   errs.password = "Password is required.";
    else if (password.length < 6)    errs.password = "Password must be at least 6 characters.";
    return errs;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setGlobalError(""); setFieldErrors({});
    const errs = validate();
    if (Object.keys(errs).length) { setFieldErrors(errs); return; }
    if (rateLimited) { setGlobalError("Too many attempts. Please wait before trying again."); return; }

    setLoading(true);
    try {
      const { access_token } = await api.login(email.trim(), password);
      setToken(access_token);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      const msg = err.message || "";
      // Use exact error codes returned by the backend for format issues.
      // NEVER parse the free-text authentication failure message —
      // any attempt to distinguish "wrong email" from "wrong password"
      // would allow attackers to enumerate valid accounts.
      if (msg.includes("429") || msg.toLowerCase().includes("too many")) {
        setRateLimited(true);
        setGlobalError("Too many failed attempts. This IP is temporarily blocked. Try again in 15 minutes.");
        setTimeout(() => setRateLimited(false), 15 * 60 * 1000);
      } else if (msg === "email_required" || msg === "email_format") {
        setFieldErrors({ email: "Please enter a valid email address (e.g. you@example.com)." });
      } else if (msg === "password_required" || msg === "password_too_long") {
        setFieldErrors({ password: "Please enter your password." });
      } else {
        // 401 wrong credentials, 500 server error, anything else → same generic message
        setGlobalError("Invalid email or password. Please check your credentials and try again.");
      }
    } finally { setLoading(false); }
  }

  return (
    <div className="min-h-screen flex" style={{ fontFamily: "Inter, sans-serif" }}>
      {/* Left panel */}
      <div className="hidden lg:flex w-[52%] flex-col justify-between p-12 relative overflow-hidden"
           style={{ background: "linear-gradient(145deg,#0d0b22 0%,#12103a 50%,#0d1230 100%)" }}>
        {/* Glow effects */}
        {[{top:-80,right:-80,size:400,color:"rgba(109,63,240,0.2)"},{bottom:-120,left:-60,size:500,color:"rgba(60,80,220,0.15)"},{top:"40%",left:"60%",size:200,color:"rgba(150,100,255,0.1)"}].map((g,i)=>(
          <div key={i} style={{ position:"absolute", borderRadius:"50%", pointerEvents:"none",
            top:g.top, right:g.right, bottom:g.bottom, left:g.left,
            width:g.size, height:g.size,
            background:`radial-gradient(circle,${g.color} 0%,transparent 70%)` }} />
        ))}

        <div className="relative z-10 flex items-center gap-3">
          <VectisLogo size={36} />
          <div>
            <div className="font-bold text-white text-xl tracking-tight">{PRODUCT_NAME}</div>
            <div style={{ color:"rgba(255,255,255,0.4)", fontSize:11, marginTop:1 }}>API Security Platform</div>
          </div>
        </div>

        <div className="relative z-10">
          <h1 className="font-bold leading-tight mb-4" style={{ fontSize:"2.6rem", color:"#ffffff", letterSpacing:"-0.04em" }}>
            API Security Testing<br />
            <span style={{ background:"linear-gradient(90deg,#9b84ff,#6d3ff0)", WebkitBackgroundClip:"text", WebkitTextFillColor:"transparent" }}>
              Built for Professionals
            </span>
          </h1>
          <p style={{ color:"rgba(255,255,255,0.5)", fontSize:"1rem", lineHeight:1.7, maxWidth:400 }}>
            Automated DAST scanning, compliance mapping, and vulnerability management — self-hosted, no data leaves your infrastructure.
          </p>
          <div className="mt-10 space-y-5">
            {FEATURES.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="flex items-start gap-3.5">
                <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
                     style={{ background:"rgba(109,63,240,0.2)", border:"1px solid rgba(109,63,240,0.3)" }}>
                  <Icon style={{ width:16, height:16, color:"#9b84ff" }} />
                </div>
                <div>
                  <div className="font-semibold text-sm" style={{ color:"rgba(255,255,255,0.85)" }}>{title}</div>
                  <div className="text-xs mt-0.5" style={{ color:"rgba(255,255,255,0.4)", lineHeight:1.5 }}>{desc}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="relative z-10 text-xs" style={{ color:"rgba(255,255,255,0.25)" }}>
          © {new Date().getFullYear()} {PRODUCT_NAME} · Information Security & Compliance
        </div>
      </div>

      {/* Right panel */}
      <div className="flex-1 flex items-center justify-center p-8" style={{ background:"var(--bg)" }}>
        <div className="w-full max-w-sm animate-slide-up">
          <div className="flex items-center gap-2.5 mb-8 lg:hidden">
            <VectisLogo size={32} />
            <span className="font-bold text-xl" style={{ color:"var(--text-primary)", letterSpacing:"-0.03em" }}>{PRODUCT_NAME}</span>
          </div>

          <div className="rounded-2xl p-8" style={{ background:"var(--surface)", border:"1px solid var(--border)", boxShadow:"var(--shadow-card)" }}>
            <div className="mb-6">
              <h2 className="font-bold text-2xl mb-1" style={{ color:"var(--text-primary)", letterSpacing:"-0.03em" }}>Sign in</h2>
              <p className="text-sm" style={{ color:"var(--text-secondary)" }}>Access your security platform</p>
            </div>

            {sessionExpired && (
              <div className="alert-warning mb-4 flex items-center gap-2 animate-fade-in">
                <Lock style={{ width:14, height:14, flexShrink:0 }} />
                Session expired after 20 minutes of inactivity. Please sign in again.
              </div>
            )}

            {globalError && (
              <div className="alert-error mb-4 flex items-center gap-2 animate-fade-in">
                <AlertCircle style={{ width:14, height:14, flexShrink:0 }} />
                {globalError}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4" noValidate autoComplete="off">
              {/* Decoy fields: browsers that ignore autoComplete="off" on the
                  real fields will attach their autofill/saved-credential
                  suggestions to these hidden inputs instead. */}
              <input type="text" name="fake-username" autoComplete="username" style={{ position:"absolute", left:"-9999px", width:1, height:1, opacity:0 }} tabIndex={-1} aria-hidden="true" />
              <input type="password" name="fake-password" autoComplete="new-password" style={{ position:"absolute", left:"-9999px", width:1, height:1, opacity:0 }} tabIndex={-1} aria-hidden="true" />

              <div>
                <label className="form-label">Email address</label>
                <div className="relative">
                  <Mail className="absolute left-3 top-1/2 -translate-y-1/2" style={{ width:15, height:15, color: fieldErrors.email ? "var(--danger)" : "var(--text-muted)" }} />
                  <input
                    type="email" className="form-input" name="vectis-login-id-x7q" autoComplete="off"
                    data-lpignore="true" data-1p-ignore autoFocus
                    readOnly onFocus={e => e.target.removeAttribute("readonly")}
                    style={{ paddingLeft:"2.25rem", borderColor: fieldErrors.email ? "var(--danger)" : undefined }}
                    placeholder="you@example.com"
                    value={email} onChange={e => { setEmail(e.target.value); setFieldErrors(p=>({...p,email:""})); }}
                  />
                </div>
                <FieldError msg={fieldErrors.email} />
              </div>

              <div>
                <label className="form-label">Password</label>
                <div className="relative">
                  <Lock className="absolute left-3 top-1/2 -translate-y-1/2" style={{ width:15, height:15, color: fieldErrors.password ? "var(--danger)" : "var(--text-muted)" }} />
                  <input
                    type={showPw ? "text" : "password"} className="form-input" name="vectis-login-secret-x7q" autoComplete="new-password"
                    data-lpignore="true" data-1p-ignore
                    readOnly onFocus={e => e.target.removeAttribute("readonly")}
                    style={{ paddingLeft:"2.25rem", paddingRight:"2.25rem", borderColor: fieldErrors.password ? "var(--danger)" : undefined }}
                    placeholder="••••••••"
                    value={password} onChange={e => { setPassword(e.target.value); setFieldErrors(p=>({...p,password:""})); }}
                  />
                  <button type="button" onClick={() => setShowPw(p=>!p)}
                    className="absolute right-3 top-1/2 -translate-y-1/2"
                    style={{ background:"none", border:"none", cursor:"pointer", padding:0, color:"var(--text-muted)" }}>
                    {showPw ? <EyeOff style={{width:15,height:15}}/> : <Eye style={{width:15,height:15}}/>}
                  </button>
                </div>
                <FieldError msg={fieldErrors.password} />
              </div>

              <button type="submit" disabled={loading || rateLimited} className="btn-primary w-full mt-2"
                style={{ padding:"0.6875rem 1rem", fontSize:"0.9rem" }}>
                {loading
                  ? <span className="flex items-center gap-2 justify-center"><span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"/>Signing in…</span>
                  : <span className="flex items-center gap-2 justify-center">Sign in <ArrowRight style={{width:15,height:15}}/></span>}
              </button>
            </form>
          </div>

          <p className="text-center text-xs mt-5" style={{ color:"var(--text-secondary)", fontWeight: 500 }}>
            {PRODUCT_NAME} · Self-hosted · Session auto-expires after 20 minutes of inactivity
          </p>
        </div>
      </div>
    </div>
  );
}
