import { useState, useEffect, useCallback, useRef } from "react";

const API = import.meta.env.VITE_API_URL || "http://localhost:8000";
const WS  = (import.meta.env.VITE_WS_URL  || "ws://localhost:8000") + "/ws";

// ─── Constants ──────────────────────────────────────────────────
const SEV_CONFIG = {
  critical: { color: "var(--sev-critical)", bg: "rgba(255,45,85,0.12)",  border: "rgba(255,45,85,0.3)",  label: "CRIT"  },
  high:     { color: "var(--sev-high)",     bg: "rgba(255,107,53,0.12)", border: "rgba(255,107,53,0.3)", label: "HIGH"  },
  medium:   { color: "var(--sev-medium)",   bg: "rgba(255,214,10,0.10)", border: "rgba(255,214,10,0.3)", label: "MED"   },
  low:      { color: "var(--sev-low)",      bg: "rgba(48,213,200,0.10)", border: "rgba(48,213,200,0.3)", label: "LOW"   },
  info:     { color: "var(--sev-info)",     bg: "rgba(99,110,123,0.10)", border: "rgba(99,110,123,0.3)", label: "INFO"  },
};

const MODE_CONFIG = {
  cloud: { color: "var(--mode-cloud)", label: "CLOUD",  icon: "☁", desc: "DigitalOcean / Vultr / Linode" },
  htb:   { color: "var(--mode-htb)",   label: "HTB",    icon: "⬡", desc: "HackTheBox via OpenVPN"      },
  local: { color: "var(--mode-local)", label: "LOCAL",  icon: "⌂", desc: "Local Lab 192.168.0.x"       },
};

const STATUS_CONFIG = {
  pending:      { color: "var(--text-muted)",   label: "PENDING",      dot: "#4d6680" },
  provisioning: { color: "#ffd60a",             label: "PROVISIONING", dot: "#ffd60a" },
  running:      { color: "var(--accent-blue)",  label: "RUNNING",      dot: "#3b9eff" },
  synthesizing: { color: "var(--accent-purple)", label: "SYNTHESIZING", dot: "#a855f7" },
  complete:     { color: "var(--accent-green)", label: "COMPLETE",     dot: "#00ff9d" },
  failed:       { color: "var(--sev-critical)", label: "FAILED",       dot: "#ff2d55" },
  cancelled:    { color: "var(--text-ghost)",   label: "CANCELLED",    dot: "#2a3d52" },
};

const PHASE_ORDER = ["pending","provisioning","running","synthesizing","complete"];

// ─── Hooks ──────────────────────────────────────────────────────
function useWebSocket(onMessage) {
  const wsRef = useRef(null);
  const reconnectTimer = useRef(null);

  const connect = useCallback(() => {
    try {
      const ws = new WebSocket(WS);
      wsRef.current = ws;
      ws.onmessage = (e) => {
        try { onMessage(JSON.parse(e.data)); } catch {}
      };
      ws.onclose = () => {
        reconnectTimer.current = setTimeout(connect, 3000);
      };
    } catch {}
  }, [onMessage]);

  useEffect(() => {
    connect();
    return () => {
      wsRef.current?.close();
      clearTimeout(reconnectTimer.current);
    };
  }, [connect]);
}

async function apiFetch(path, opts = {}) {
  const r = await fetch(API + path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

// ─── Micro Components ───────────────────────────────────────────
function SevBadge({ severity, pulse }) {
  const cfg = SEV_CONFIG[severity] || SEV_CONFIG.info;
  return (
    <span style={{
      color: cfg.color, background: cfg.bg,
      border: `1px solid ${cfg.border}`,
      borderRadius: 3, padding: "1px 6px",
      fontSize: 10, fontWeight: 700, letterSpacing: "0.08em",
      flexShrink: 0,
    }}
    className={pulse && severity === "critical" ? "pulse-critical" : ""}>
      {cfg.label}
    </span>
  );
}

function ModeBadge({ mode }) {
  const cfg = MODE_CONFIG[mode] || MODE_CONFIG.local;
  return (
    <span style={{
      color: cfg.color, background: `${cfg.color}15`,
      border: `1px solid ${cfg.color}40`,
      borderRadius: 3, padding: "2px 8px",
      fontSize: 11, fontWeight: 600, letterSpacing: "0.1em",
      display: "flex", alignItems: "center", gap: 5,
    }}>
      <span>{cfg.icon}</span> {cfg.label}
    </span>
  );
}

function StatusDot({ status, size = 8 }) {
  const cfg = STATUS_CONFIG[status] || STATUS_CONFIG.pending;
  const active = ["provisioning","running","synthesizing"].includes(status);
  return (
    <span style={{ position: "relative", display: "inline-flex", alignItems: "center", justifyContent: "center", width: size, height: size }}>
      {active && (
        <span style={{
          position: "absolute", inset: 0, borderRadius: "50%",
          background: cfg.dot, opacity: 0.4,
        }} className="radar-ping" />
      )}
      <span style={{ width: size, height: size, borderRadius: "50%", background: cfg.dot, display: "block", flexShrink: 0 }} />
    </span>
  );
}

function Panel({ children, className = "", style = {}, title, badge }) {
  return (
    <div style={{
      background: "var(--bg-panel)", border: "1px solid var(--border)",
      borderRadius: 8, display: "flex", flexDirection: "column",
      overflow: "hidden", ...style
    }} className={className}>
      {title && (
        <div style={{
          padding: "10px 14px", borderBottom: "1px solid var(--border-dim)",
          display: "flex", alignItems: "center", justifyContent: "space-between",
          flexShrink: 0,
        }}>
          <span style={{ color: "var(--text-muted)", fontSize: 10, fontWeight: 600, letterSpacing: "0.12em", textTransform: "uppercase" }}>
            {title}
          </span>
          {badge}
        </div>
      )}
      {children}
    </div>
  );
}

function Kbd({ children }) {
  return (
    <span style={{
      background: "var(--bg-surface)", border: "1px solid var(--border)",
      borderRadius: 3, padding: "1px 5px", fontSize: 10, color: "var(--text-muted)",
    }}>{children}</span>
  );
}

// ─── Phase Progress Bar ─────────────────────────────────────────
function PhaseBar({ status }) {
  const idx  = PHASE_ORDER.indexOf(status);
  const pct  = idx < 0 ? 0 : Math.round((idx / (PHASE_ORDER.length - 1)) * 100);
  const cfg  = STATUS_CONFIG[status] || STATUS_CONFIG.pending;
  const active = ["provisioning","running","synthesizing"].includes(status);

  return (
    <div style={{ width: "100%", position: "relative" }}>
      <div style={{
        height: 3, background: "var(--bg-surface)",
        borderRadius: 2, overflow: "hidden", position: "relative",
      }}>
        <div style={{
          height: "100%", width: `${pct}%`,
          background: cfg.dot, borderRadius: 2,
          transition: "width 0.8s ease",
          position: "relative", overflow: "hidden",
        }}>
          {active && (
            <div style={{
              position: "absolute", inset: 0,
              background: "linear-gradient(90deg, transparent, rgba(255,255,255,0.4), transparent)",
              width: "30%",
            }} className="scan-sweep" />
          )}
        </div>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", marginTop: 4 }}>
        {PHASE_ORDER.filter(p => p !== "pending").map((phase, i) => (
          <span key={phase} style={{
            fontSize: 9, letterSpacing: "0.06em", textTransform: "uppercase",
            color: PHASE_ORDER.indexOf(status) >= PHASE_ORDER.indexOf(phase)
              ? cfg.dot : "var(--text-ghost)",
            transition: "color 0.4s",
          }}>
            {phase.slice(0, 5)}
          </span>
        ))}
      </div>
    </div>
  );
}

// ─── VPN Status Widget ──────────────────────────────────────────
function VPNStatus({ mode }) {
  const [vpn, setVpn] = useState(null);

  useEffect(() => {
    if (mode !== "htb") return;
    const check = async () => {
      try { setVpn(await apiFetch("/api/vpn/status")); } catch {}
    };
    check();
    const t = setInterval(check, 10000);
    return () => clearInterval(t);
  }, [mode]);

  if (mode !== "htb") return null;

  return (
    <div style={{
      display: "flex", alignItems: "center", gap: 8,
      padding: "6px 12px", borderRadius: 6,
      background: vpn?.connected ? "rgba(0,255,157,0.08)" : "rgba(255,45,85,0.08)",
      border: `1px solid ${vpn?.connected ? "rgba(0,255,157,0.25)" : "rgba(255,45,85,0.25)"}`,
    }}>
      <span style={{
        width: 7, height: 7, borderRadius: "50%",
        background: vpn?.connected ? "var(--accent-green)" : "var(--sev-critical)",
        flexShrink: 0,
      }} className={vpn?.connected ? "radar-ping" : ""} />
      <span style={{ fontSize: 11, color: vpn?.connected ? "var(--accent-green)" : "var(--sev-critical)" }}>
        {vpn?.connected ? `VPN ${vpn.ip}` : "VPN DOWN"}
      </span>
    </div>
  );
}

// ─── Scan Card (sidebar) ────────────────────────────────────────
function ScanCard({ scan, selected, onClick }) {
  const cfg = STATUS_CONFIG[scan.status] || STATUS_CONFIG.pending;
  const mcfg = MODE_CONFIG[scan.mode] || MODE_CONFIG.local;
  const host = scan.target.replace(/https?:\/\//, "").split("/")[0];

  return (
    <div onClick={onClick} style={{
      padding: "10px 12px", cursor: "pointer",
      borderBottom: "1px solid var(--border-dim)",
      background: selected ? "var(--bg-surface)" : "transparent",
      borderLeft: selected ? `2px solid ${mcfg.color}` : "2px solid transparent",
      transition: "all 0.15s",
    }}
    onMouseEnter={e => { if (!selected) e.currentTarget.style.background = "var(--bg-hover)"; }}
    onMouseLeave={e => { if (!selected) e.currentTarget.style.background = "transparent"; }}>
      <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 5 }}>
        <StatusDot status={scan.status} />
        <span style={{ color: "var(--text-bright)", fontWeight: 500, fontSize: 12, flex: 1,
                       overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {host}
        </span>
        <span style={{ color: mcfg.color, fontSize: 10, fontWeight: 600 }}>{mcfg.icon}</span>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span style={{ color: cfg.color, fontSize: 10, letterSpacing: "0.05em" }}>
          {cfg.label}
        </span>
        <span style={{ color: "var(--text-muted)", fontSize: 10 }}>
          {scan.findings_count} findings
        </span>
      </div>
      {["provisioning","running","synthesizing"].includes(scan.status) && (
        <div style={{ marginTop: 6 }}>
          <PhaseBar status={scan.status} />
        </div>
      )}
    </div>
  );
}

// ─── Finding Row ────────────────────────────────────────────────
function FindingRow({ finding, idx }) {
  const [expanded, setExpanded] = useState(false);
  const path = finding.url.replace(/https?:\/\/[^/]+/, "") || "/";

  return (
    <div style={{
      borderBottom: "1px solid var(--border-dim)",
      background: expanded ? "var(--bg-surface)" : "transparent",
    }} className="finding-enter">
      <div onClick={() => setExpanded(!expanded)} style={{
        display: "flex", alignItems: "center", gap: 8,
        padding: "8px 14px", cursor: "pointer",
        transition: "background 0.1s",
      }}
      onMouseEnter={e => { if (!expanded) e.currentTarget.style.background = "var(--bg-hover)"; }}
      onMouseLeave={e => { if (!expanded) e.currentTarget.style.background = "transparent"; }}>
        <span style={{ color: "var(--text-ghost)", fontSize: 10, width: 24, flexShrink: 0, textAlign: "right" }}>
          {String(idx).padStart(2, "0")}
        </span>
        <SevBadge severity={finding.severity} pulse={idx < 3} />
        <span style={{ flex: 1, color: "var(--text-bright)", fontSize: 12,
                       overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {finding.title}
        </span>
        <span style={{ color: "var(--text-ghost)", fontSize: 10, maxWidth: 160,
                       overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flexShrink: 0 }}>
          {path}
        </span>
        <span style={{ color: "var(--text-ghost)", fontSize: 10, flexShrink: 0 }}>
          {expanded ? "▲" : "▼"}
        </span>
      </div>

      {expanded && (
        <div style={{ padding: "0 14px 12px 46px", display: "flex", flexDirection: "column", gap: 8 }}>
          <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 12, lineHeight: 1.7 }}>
            {finding.description}
          </p>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
            <InfoField label="URL" value={finding.url} mono color="var(--accent-blue)" />
            {finding.parameter && <InfoField label="Parameter" value={finding.parameter} mono color="var(--sev-medium)" />}
            {finding.owasp_category && <InfoField label="OWASP" value={finding.owasp_category} />}
            {finding.cvss_score && <InfoField label="CVSS" value={finding.cvss_score} color={finding.cvss_score >= 9 ? "var(--sev-critical)" : finding.cvss_score >= 7 ? "var(--sev-high)" : "var(--sev-medium)"} />}
          </div>
          {finding.evidence?.payload && (
            <div style={{ background: "var(--bg-void)", border: "1px solid var(--border)", borderRadius: 4, padding: "8px 10px" }}>
              <div style={{ fontSize: 9, color: "var(--text-ghost)", marginBottom: 4, letterSpacing: "0.1em" }}>PAYLOAD</div>
              <code style={{ color: "var(--sev-high)", fontSize: 11 }}>{finding.evidence.payload}</code>
            </div>
          )}
          {finding.remediation && (
            <div style={{ display: "flex", gap: 6, alignItems: "flex-start" }}>
              <span style={{ color: "var(--accent-green)", fontSize: 10, flexShrink: 0, marginTop: 1 }}>FIX →</span>
              <span style={{ color: "var(--accent-green)", fontSize: 11, opacity: 0.85 }}>{finding.remediation}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function InfoField({ label, value, mono, color }) {
  return (
    <div>
      <div style={{ fontSize: 9, color: "var(--text-ghost)", letterSpacing: "0.1em", marginBottom: 2 }}>{label}</div>
      <div style={{
        fontSize: 11, color: color || "var(--text-main)",
        fontFamily: mono ? "'JetBrains Mono', monospace" : "inherit",
        overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
      }}>{value}</div>
    </div>
  );
}

// ─── Stats Row ──────────────────────────────────────────────────
function ScanStats({ findings }) {
  const counts = findings.reduce((acc, f) => {
    acc[f.severity] = (acc[f.severity] || 0) + 1;
    return acc;
  }, {});

  return (
    <div style={{ display: "flex", gap: 1 }}>
      {["critical","high","medium","low","info"].map(sev => {
        const n   = counts[sev] || 0;
        const cfg = SEV_CONFIG[sev];
        return (
          <div key={sev} style={{
            display: "flex", flexDirection: "column", alignItems: "center",
            padding: "6px 12px", background: n > 0 ? cfg.bg : "transparent",
            borderRadius: 4, minWidth: 48,
          }}>
            <span style={{ fontSize: 18, fontWeight: 700, color: n > 0 ? cfg.color : "var(--text-ghost)", fontFamily: "'Syne', sans-serif", lineHeight: 1 }}>
              {n}
            </span>
            <span style={{ fontSize: 9, color: n > 0 ? cfg.color : "var(--text-ghost)", marginTop: 2, letterSpacing: "0.08em" }}>
              {cfg.label}
            </span>
          </div>
        );
      })}
    </div>
  );
}

// ─── New Scan Modal ─────────────────────────────────────────────
function NewScanModal({ onClose, onCreate, serverMode }) {
  const [target, setTarget] = useState("");
  const [agents, setAgents] = useState(["crawler","injection","auth","api_tester","business_logic"]);
  const [rateLimit, setRateLimit] = useState(30);
  const [maxDepth, setMaxDepth] = useState(5);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef(null);

  useEffect(() => { setTimeout(() => inputRef.current?.focus(), 50); }, []);

  const mcfg = MODE_CONFIG[serverMode] || MODE_CONFIG.local;

  const toggleAgent = (a) => setAgents(p =>
    p.includes(a) ? (p.length > 1 ? p.filter(x => x !== a) : p) : [...p, a]);

  const handleStart = async () => {
    if (!target.trim()) { setError("Target URL is required"); return; }
    if (!target.startsWith("http")) { setError("URL must start with http:// or https://"); return; }
    setLoading(true);
    setError("");
    try {
      const result = await apiFetch("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          scope: { target_url: target.trim(), max_depth: maxDepth,
                   follow_redirects: true, include_subdomains: false },
          agents, timeout_seconds: 7200, rate_limit: rateLimit, stealth_mode: true,
        }),
      });
      onCreate(result);
      onClose();
    } catch (e) {
      setError(e.message || "Failed to start scan");
    } finally {
      setLoading(false);
    }
  };

  const ALL_AGENTS = [
    { id: "crawler",        label: "Crawler",       desc: "Maps endpoints, forms, JS, tech stack" },
    { id: "injection",      label: "Injection",     desc: "SQLi · XSS · SSTI · CMDi · XXE" },
    { id: "auth",           label: "Auth",          desc: "Login bypass · JWT · OAuth · Brute" },
    { id: "api_tester",     label: "API Tester",    desc: "BOLA · GraphQL · Mass assign · Rate" },
    { id: "business_logic", label: "Biz Logic",     desc: "IDOR · Race · Workflow · Price tamper" },
  ];

  return (
    <div style={{
      position: "fixed", inset: 0, background: "rgba(8,11,15,0.85)",
      backdropFilter: "blur(8px)", display: "flex", alignItems: "center",
      justifyContent: "center", zIndex: 100,
    }} onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div style={{
        background: "var(--bg-panel)", border: "1px solid var(--border)",
        borderRadius: 12, width: 520, padding: 24,
        boxShadow: "0 32px 80px rgba(0,0,0,0.6)",
      }}>
        {/* Header */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 20 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 16, fontFamily: "'Syne', sans-serif", color: "var(--text-bright)", fontWeight: 700 }}>
              New Scan
            </h2>
            <div style={{ marginTop: 4, display: "flex", alignItems: "center", gap: 8 }}>
              <ModeBadge mode={serverMode} />
              <span style={{ fontSize: 11, color: "var(--text-muted)" }}>{mcfg.desc}</span>
            </div>
          </div>
          <button onClick={onClose} style={{ background: "none", border: "none", color: "var(--text-ghost)", cursor: "pointer", fontSize: 18 }}>✕</button>
        </div>

        {/* Target input */}
        <div style={{ marginBottom: 16 }}>
          <label style={{ display: "block", fontSize: 10, color: "var(--text-muted)", letterSpacing: "0.1em", marginBottom: 6 }}>
            TARGET URL
          </label>
          <input
            ref={inputRef}
            value={target}
            onChange={e => setTarget(e.target.value)}
            onKeyDown={e => e.key === "Enter" && handleStart()}
            placeholder={serverMode === "htb" ? "http://10.129.x.x" : serverMode === "local" ? "http://192.168.0.x" : "https://target.com"}
            style={{
              width: "100%", background: "var(--bg-surface)", border: `1px solid ${error ? "var(--sev-critical)" : "var(--border)"}`,
              borderRadius: 6, padding: "10px 12px", color: "var(--text-bright)",
              fontFamily: "'JetBrains Mono', monospace", fontSize: 13, outline: "none",
              transition: "border-color 0.2s",
            }}
            onFocus={e => e.target.style.borderColor = mcfg.color}
            onBlur={e => e.target.style.borderColor = error ? "var(--sev-critical)" : "var(--border)"}
          />
          {error && <p style={{ margin: "4px 0 0", fontSize: 11, color: "var(--sev-critical)" }}>{error}</p>}
        </div>

        {/* Agents */}
        <div style={{ marginBottom: 16 }}>
          <label style={{ display: "block", fontSize: 10, color: "var(--text-muted)", letterSpacing: "0.1em", marginBottom: 8 }}>
            AGENTS
          </label>
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {ALL_AGENTS.map(a => {
              const on = agents.includes(a.id);
              return (
                <div key={a.id} onClick={() => toggleAgent(a.id)} style={{
                  display: "flex", alignItems: "center", gap: 10, padding: "8px 10px",
                  borderRadius: 6, cursor: "pointer",
                  background: on ? `${mcfg.color}10` : "var(--bg-surface)",
                  border: `1px solid ${on ? `${mcfg.color}40` : "var(--border-dim)"}`,
                  transition: "all 0.15s",
                }}>
                  <div style={{
                    width: 16, height: 16, borderRadius: 3, flexShrink: 0,
                    background: on ? mcfg.color : "var(--bg-hover)",
                    display: "flex", alignItems: "center", justifyContent: "center",
                    fontSize: 10, color: on ? "#000" : "transparent", transition: "all 0.15s",
                  }}>✓</div>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 12, color: on ? "var(--text-bright)" : "var(--text-muted)", fontWeight: 500 }}>
                      {a.label}
                    </div>
                    <div style={{ fontSize: 10, color: "var(--text-ghost)" }}>{a.desc}</div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Settings row */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, marginBottom: 20 }}>
          <div>
            <label style={{ display: "block", fontSize: 10, color: "var(--text-muted)", letterSpacing: "0.1em", marginBottom: 6 }}>
              RATE LIMIT <span style={{ color: mcfg.color }}>{rateLimit} req/s</span>
            </label>
            <input type="range" min="5" max="100" value={rateLimit}
              onChange={e => setRateLimit(Number(e.target.value))}
              style={{ width: "100%", accentColor: mcfg.color }} />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 10, color: "var(--text-muted)", letterSpacing: "0.1em", marginBottom: 6 }}>
              MAX DEPTH <span style={{ color: mcfg.color }}>{maxDepth}</span>
            </label>
            <input type="range" min="1" max="10" value={maxDepth}
              onChange={e => setMaxDepth(Number(e.target.value))}
              style={{ width: "100%", accentColor: mcfg.color }} />
          </div>
        </div>

        {/* Actions */}
        <div style={{ display: "flex", gap: 10 }}>
          <button onClick={onClose} style={{
            flex: 1, padding: "10px 0", borderRadius: 6,
            background: "none", border: "1px solid var(--border)",
            color: "var(--text-muted)", cursor: "pointer", fontSize: 13,
            fontFamily: "'JetBrains Mono', monospace",
          }}>Cancel</button>
          <button onClick={handleStart} disabled={loading} style={{
            flex: 2, padding: "10px 0", borderRadius: 6,
            background: loading ? "var(--bg-surface)" : mcfg.color,
            border: "none", color: loading ? "var(--text-muted)" : "#000",
            cursor: loading ? "not-allowed" : "pointer", fontSize: 13,
            fontWeight: 700, fontFamily: "'JetBrains Mono', monospace",
            transition: "all 0.2s",
          }}>
            {loading ? "Starting..." : `▶  Launch Scan`}
          </button>
        </div>
      </div>
    </div>
  );
}

// ─── Tunnel Panel ───────────────────────────────────────────────
function TunnelPanel({ tunnels, mode }) {
  const mcfg = MODE_CONFIG[mode] || MODE_CONFIG.local;
  const entries = Object.entries(tunnels);

  return (
    <Panel title="Tunnel Sessions" style={{ height: "100%" }}
      badge={<span style={{ fontSize: 10, color: mcfg.color }}>{entries.length} active</span>}>
      <div style={{ overflowY: "auto", flex: 1 }}>
        {entries.length === 0 ? (
          <div style={{ padding: 20, textAlign: "center", color: "var(--text-ghost)", fontSize: 11 }}>
            No active tunnels
          </div>
        ) : entries.map(([agentId, session]) => (
          <div key={agentId} style={{
            padding: "10px 14px", borderBottom: "1px solid var(--border-dim)",
            display: "flex", flexDirection: "column", gap: 4,
          }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span style={{ color: "var(--text-bright)", fontWeight: 500, fontSize: 12 }}>
                {agentId.replace("_", " ")}
              </span>
              <span style={{ fontSize: 9, color: mcfg.color, letterSpacing: "0.08em" }}>
                {session.provider?.toUpperCase()}
              </span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <span style={{ width: 6, height: 6, borderRadius: "50%", background: "var(--accent-green)", flexShrink: 0 }} />
              <span style={{ color: "var(--accent-green)", fontSize: 11, fontFamily: "'JetBrains Mono'" }}>
                {session.exit_ip}
              </span>
              <span style={{ color: "var(--text-ghost)", fontSize: 10 }}>→ {session.region}</span>
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

// ─── Live Events Feed ───────────────────────────────────────────
function EventsFeed({ events }) {
  const bottomRef = useRef(null);
  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: "smooth" }); }, [events]);

  return (
    <Panel title="Live Events" style={{ height: "100%" }}
      badge={<span className="blink" style={{ width: 6, height: 6, borderRadius: "50%", background: "var(--accent-green)", display: "inline-block" }} />}>
      <div style={{ overflowY: "auto", flex: 1, padding: "8px 0" }}>
        {events.map((e, i) => (
          <div key={i} style={{ padding: "4px 12px", display: "flex", gap: 8, alignItems: "flex-start" }}>
            <span style={{ color: "var(--text-ghost)", fontSize: 10, flexShrink: 0, marginTop: 1 }}>
              {e.time}
            </span>
            <span style={{ fontSize: 11, color: e.color || "var(--text-muted)", lineHeight: 1.5 }}>
              {e.message}
            </span>
          </div>
        ))}
        {events.length === 0 && (
          <div style={{ padding: 16, textAlign: "center", color: "var(--text-ghost)", fontSize: 11 }}>
            Waiting for events<span className="blink">_</span>
          </div>
        )}
        <div ref={bottomRef} />
      </div>
    </Panel>
  );
}

// ─── Main App ───────────────────────────────────────────────────
export default function App() {
  const [scans, setScans]           = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [findings, setFindings]     = useState([]);
  const [tunnels, setTunnels]       = useState({});
  const [events, setEvents]         = useState([]);
  const [serverMode, setServerMode] = useState("htb");
  const [showNew, setShowNew]       = useState(false);
  const [filter, setFilter]         = useState("all");
  const [connected, setConnected]   = useState(false);
  const [serverStatus, setServerStatus] = useState(null);

  const selectedScan = scans.find(s => s.id === selectedId);

  const addEvent = useCallback((msg, color) => {
    const time = new Date().toLocaleTimeString("en", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
    setEvents(p => [...p.slice(-99), { message: msg, color, time }]);
  }, []);

  // ── WebSocket ──────────────────────────────────────────────
  const handleWS = useCallback((data) => {
    setConnected(true);

    if (data.type === "init") {
      setServerMode(data.mode);
      setScans(data.scans || []);
      addEvent(`Connected — mode: ${data.mode.toUpperCase()}`, "var(--accent-green)");
    }
    else if (data.type === "scan_created") {
      setScans(p => [data.scan, ...p]);
      setSelectedId(data.scan.id);
      addEvent(`New scan: ${data.scan.target}`, "var(--accent-blue)");
    }
    else if (data.type === "scan_updated") {
      setScans(p => p.map(s => s.id === data.scan.id ? data.scan : s));
    }
    else if (data.type === "phase") {
      setScans(p => p.map(s => s.id === data.scan_id ? { ...s, status: data.phase } : s));
      if (data.tunnels) setTunnels(data.tunnels);
      const colors = { provisioning: "#ffd60a", running: "var(--accent-blue)",
                       synthesizing: "var(--accent-purple)", teardown: "var(--text-muted)" };
      addEvent(`Phase: ${data.phase.toUpperCase()}`, colors[data.phase]);
    }
    else if (data.type === "finding") {
      const f = data.finding;
      const sevColor = SEV_CONFIG[f.severity]?.color || "var(--text-muted)";
      addEvent(`[${f.severity.toUpperCase()}] ${f.title}`, sevColor);
      if (selectedId === data.scan_id) {
        setFindings(p => [f, ...p]);
      }
    }
    else if (data.type === "complete") {
      setScans(p => p.map(s => s.id === data.scan_id ? { ...s, status: "complete" } : s));
      setTunnels({});
      addEvent(`✓ Complete — ${data.total} findings, risk: ${data.risk_score}/10`, "var(--accent-green)");
    }
    else if (data.type === "error") {
      addEvent(`✗ Error: ${data.error}`, "var(--sev-critical)");
    }
    else if (data.type === "teardown_complete") {
      setTunnels({});
      addEvent("All VMs destroyed", "var(--text-muted)");
    }
  }, [selectedId, addEvent]);

  useWebSocket(handleWS);

  // ── Load findings when scan selected ──────────────────────
  useEffect(() => {
    if (!selectedId) return;
    setFindings([]);
    apiFetch(`/api/scans/${selectedId}/findings`)
      .then(data => setFindings(data))
      .catch(() => {});
  }, [selectedId]);

  // ── Load server status ─────────────────────────────────────
  useEffect(() => {
    apiFetch("/api/status").then(setServerStatus).catch(() => {});
    const t = setInterval(() => apiFetch("/api/status").then(setServerStatus).catch(() => {}), 15000);
    return () => clearInterval(t);
  }, []);

  // ── Filter findings ────────────────────────────────────────
  const filteredFindings = filter === "all"
    ? findings
    : findings.filter(f => f.severity === filter);

  const mcfg = MODE_CONFIG[serverMode] || MODE_CONFIG.local;

  const handleEmergencyTeardown = async () => {
    if (!confirm("Destroy ALL cloud VMs immediately?")) return;
    await apiFetch("/api/tunnels/teardown", { method: "POST" });
    addEvent("Emergency teardown initiated", "var(--sev-critical)");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh", overflow: "hidden", background: "var(--bg-void)" }}
         className="grid-bg">

      {/* ── Top Bar ─────────────────────────────────────────── */}
      <div style={{
        height: 52, borderBottom: "1px solid var(--border)",
        display: "flex", alignItems: "center", padding: "0 16px",
        background: "var(--bg-dark)", flexShrink: 0, gap: 16, zIndex: 10,
      }}>
        {/* Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <div style={{
            width: 28, height: 28, borderRadius: 6,
            background: `linear-gradient(135deg, ${mcfg.color}30, ${mcfg.color}10)`,
            border: `1px solid ${mcfg.color}50`,
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: 14,
          }}>⬡</div>
          <div>
            <div style={{ fontSize: 13, fontFamily: "'Syne', sans-serif", fontWeight: 700, color: "var(--text-bright)", lineHeight: 1 }}>
              RECON<span style={{ color: mcfg.color }}>FW</span>
            </div>
            <div style={{ fontSize: 9, color: "var(--text-ghost)", letterSpacing: "0.1em" }}>v1.0.0</div>
          </div>
        </div>

        <div style={{ width: 1, height: 20, background: "var(--border)", marginLeft: 4 }} />

        {/* Mode badge */}
        <ModeBadge mode={serverMode} />

        {/* VPN status (HTB only) */}
        <VPNStatus mode={serverMode} />

        {/* Operator IP */}
        {serverStatus && (
          <span style={{ fontSize: 11, color: "var(--text-ghost)" }}>
            operator: <span style={{ color: "var(--text-muted)" }}>{serverStatus.operator_ip}</span>
          </span>
        )}

        <div style={{ flex: 1 }} />

        {/* Connection status */}
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <span style={{ width: 6, height: 6, borderRadius: "50%", background: connected ? "var(--accent-green)" : "var(--sev-critical)" }} />
          <span style={{ fontSize: 10, color: connected ? "var(--accent-green)" : "var(--sev-critical)" }}>
            {connected ? "CONNECTED" : "OFFLINE"}
          </span>
        </div>

        {/* Emergency teardown */}
        {Object.keys(tunnels).length > 0 && (
          <button onClick={handleEmergencyTeardown} style={{
            background: "rgba(255,45,85,0.15)", border: "1px solid rgba(255,45,85,0.4)",
            color: "var(--sev-critical)", borderRadius: 6, padding: "5px 10px",
            fontSize: 11, cursor: "pointer", fontFamily: "'JetBrains Mono', monospace",
          }}>⚠ TEARDOWN</button>
        )}

        {/* New scan */}
        <button onClick={() => setShowNew(true)} style={{
          background: mcfg.color, border: "none", color: "#000",
          borderRadius: 6, padding: "7px 14px", fontSize: 12, fontWeight: 700,
          cursor: "pointer", fontFamily: "'JetBrains Mono', monospace",
          letterSpacing: "0.02em",
        }}>+ New Scan</button>
      </div>

      {/* ── Main Layout ─────────────────────────────────────── */}
      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>

        {/* Left sidebar — scan list */}
        <div style={{
          width: 220, borderRight: "1px solid var(--border)",
          display: "flex", flexDirection: "column", flexShrink: 0,
          background: "var(--bg-dark)",
        }}>
          <div style={{
            padding: "10px 12px", borderBottom: "1px solid var(--border-dim)",
            display: "flex", alignItems: "center", justifyContent: "space-between",
          }}>
            <span style={{ fontSize: 10, color: "var(--text-ghost)", letterSpacing: "0.12em" }}>SCANS</span>
            <span style={{ fontSize: 10, color: "var(--text-muted)" }}>{scans.length}</span>
          </div>
          <div style={{ overflowY: "auto", flex: 1 }}>
            {scans.length === 0 ? (
              <div style={{ padding: 16, textAlign: "center" }}>
                <p style={{ color: "var(--text-ghost)", fontSize: 11, margin: "0 0 8px" }}>No scans yet</p>
                <button onClick={() => setShowNew(true)} style={{
                  background: "none", border: `1px solid ${mcfg.color}40`,
                  color: mcfg.color, borderRadius: 4, padding: "4px 10px",
                  fontSize: 11, cursor: "pointer",
                }}>Start one</button>
              </div>
            ) : scans.map(scan => (
              <ScanCard key={scan.id} scan={scan}
                selected={scan.id === selectedId}
                onClick={() => setSelectedId(scan.id)} />
            ))}
          </div>
        </div>

        {/* Center — findings */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
          {selectedScan ? (
            <>
              {/* Scan header */}
              <div style={{
                padding: "10px 16px", borderBottom: "1px solid var(--border)",
                background: "var(--bg-dark)", flexShrink: 0,
                display: "flex", alignItems: "center", gap: 12,
              }}>
                <StatusDot status={selectedScan.status} size={10} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{
                    fontSize: 14, fontFamily: "'Syne', sans-serif", fontWeight: 600,
                    color: "var(--text-bright)", overflow: "hidden",
                    textOverflow: "ellipsis", whiteSpace: "nowrap",
                  }}>{selectedScan.target}</div>
                  <div style={{ display: "flex", gap: 12, alignItems: "center", marginTop: 2 }}>
                    <span style={{ color: (STATUS_CONFIG[selectedScan.status] || STATUS_CONFIG.pending).color, fontSize: 10 }}>
                      {(STATUS_CONFIG[selectedScan.status] || STATUS_CONFIG.pending).label}
                    </span>
                    <span style={{ color: "var(--text-ghost)", fontSize: 10 }}>
                      {selectedScan.agents?.join(" · ")}
                    </span>
                  </div>
                </div>
                <ScanStats findings={findings} />
              </div>

              {/* Phase bar */}
              {["provisioning","running","synthesizing"].includes(selectedScan.status) && (
                <div style={{ padding: "8px 16px", borderBottom: "1px solid var(--border-dim)", background: "var(--bg-dark)" }}>
                  <PhaseBar status={selectedScan.status} />
                </div>
              )}

              {/* Severity filter */}
              <div style={{
                display: "flex", gap: 4, padding: "8px 14px",
                borderBottom: "1px solid var(--border-dim)", flexShrink: 0,
                background: "var(--bg-dark)",
              }}>
                {["all","critical","high","medium","low","info"].map(sev => {
                  const cfg = sev === "all" ? { color: "var(--text-muted)", label: "ALL" } : SEV_CONFIG[sev];
                  const active = filter === sev;
                  return (
                    <button key={sev} onClick={() => setFilter(sev)} style={{
                      background: active ? `${cfg.color}15` : "none",
                      border: `1px solid ${active ? `${cfg.color}50` : "transparent"}`,
                      color: active ? cfg.color : "var(--text-ghost)",
                      borderRadius: 4, padding: "3px 8px", fontSize: 10,
                      cursor: "pointer", fontFamily: "'JetBrains Mono', monospace",
                      letterSpacing: "0.06em",
                    }}>{cfg.label || sev.toUpperCase()}</button>
                  );
                })}
                <div style={{ flex: 1 }} />
                <span style={{ fontSize: 10, color: "var(--text-ghost)", alignSelf: "center" }}>
                  {filteredFindings.length} finding{filteredFindings.length !== 1 ? "s" : ""}
                </span>
              </div>

              {/* Findings list */}
              <div style={{ overflowY: "auto", flex: 1 }}>
                {filteredFindings.length === 0 ? (
                  <div style={{ padding: 40, textAlign: "center" }}>
                    {["provisioning","running","synthesizing"].includes(selectedScan.status) ? (
                      <div>
                        <div style={{ fontSize: 24, marginBottom: 8 }}>⬡</div>
                        <p style={{ color: "var(--text-muted)", fontSize: 12, margin: 0 }}>
                          Scan in progress<span className="blink">_</span>
                        </p>
                      </div>
                    ) : (
                      <p style={{ color: "var(--text-ghost)", fontSize: 12, margin: 0 }}>
                        No findings{filter !== "all" ? ` with severity "${filter}"` : ""}
                      </p>
                    )}
                  </div>
                ) : filteredFindings.map((f, i) => (
                  <FindingRow key={f.id} finding={f} idx={i + 1} />
                ))}
              </div>
            </>
          ) : (
            <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column", gap: 12 }}>
              <div style={{ fontSize: 48, opacity: 0.1 }}>⬡</div>
              <p style={{ color: "var(--text-ghost)", fontSize: 13, margin: 0 }}>
                Select a scan or start a new one
              </p>
              <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
                <Kbd>N</Kbd><span style={{ color: "var(--text-ghost)", fontSize: 11 }}>new scan</span>
              </div>
            </div>
          )}
        </div>

        {/* Right panel — tunnels + events */}
        <div style={{
          width: 240, borderLeft: "1px solid var(--border)",
          display: "flex", flexDirection: "column", flexShrink: 0,
          background: "var(--bg-dark)",
        }}>
          {/* Tunnel sessions — top half */}
          <div style={{ flex: 1, display: "flex", flexDirection: "column", borderBottom: "1px solid var(--border)", overflow: "hidden" }}>
            <TunnelPanel tunnels={tunnels} mode={serverMode} />
          </div>

          {/* Live events — bottom half */}
          <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
            <EventsFeed events={events} />
          </div>
        </div>
      </div>

      {/* ── Status Bar ──────────────────────────────────────── */}
      <div style={{
        height: 24, borderTop: "1px solid var(--border)",
        background: "var(--bg-dark)", display: "flex", alignItems: "center",
        padding: "0 14px", gap: 16, flexShrink: 0,
      }}>
        {serverStatus && (
          <>
            <span style={{ fontSize: 10, color: "var(--text-ghost)" }}>
              active: <span style={{ color: "var(--text-muted)" }}>{serverStatus.active_scans}</span>
            </span>
            <span style={{ fontSize: 10, color: "var(--text-ghost)" }}>
              total findings: <span style={{ color: "var(--text-muted)" }}>{serverStatus.total_findings}</span>
            </span>
            {serverStatus.proxmox_host && (
              <span style={{ fontSize: 10, color: "var(--text-ghost)" }}>
                proxmox: <span style={{ color: "var(--text-muted)" }}>{serverStatus.proxmox_host}</span>
              </span>
            )}
          </>
        )}
        <div style={{ flex: 1 }} />
        <span style={{ fontSize: 10, color: "var(--text-ghost)" }}>
          <span style={{ color: mcfg.color }}>{mcfg.icon}</span> {mcfg.desc}
        </span>
      </div>

      {/* ── New Scan Modal ───────────────────────────────────── */}
      {showNew && (
        <NewScanModal
          serverMode={serverMode}
          onClose={() => setShowNew(false)}
          onCreate={(result) => {
            addEvent(`Scan launched: ${result.scan_id.slice(0, 8)}`, "var(--accent-blue)");
          }}
        />
      )}

      {/* ── Keyboard shortcut: N = new scan ─────────────────── */}
      {useEffect(() => {
        const handler = (e) => {
          if (e.key === "n" && !showNew && document.activeElement.tagName !== "INPUT") {
            setShowNew(true);
          }
          if (e.key === "Escape") setShowNew(false);
        };
        window.addEventListener("keydown", handler);
        return () => window.removeEventListener("keydown", handler);
      }, [showNew])}
    </div>
  );
}
