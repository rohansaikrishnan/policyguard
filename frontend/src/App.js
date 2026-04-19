import { useState } from "react";
import ReactMarkdown from "react-markdown";

const SAMPLE_POLICY = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}`;

function SeverityBadge({ severity }) {
  const colors = {
    CRITICAL: { bg: "#ff000020", text: "#cc0000", border: "#cc000040" },
    HIGH: { bg: "#ff6b0020", text: "#cc5500", border: "#cc550040" },
    MEDIUM: { bg: "#ffcc0020", text: "#997700", border: "#99770040" },
    LOW: { bg: "#00880020", text: "#006600", border: "#00660040" },
  };
  const c = colors[severity] || colors.LOW;
  return (
    <span style={{
      backgroundColor: c.bg, color: c.text, border: `1px solid ${c.border}`,
      borderRadius: "4px", padding: "2px 8px", fontSize: "11px",
      fontWeight: "700", letterSpacing: "0.5px"
    }}>
      {severity}
    </span>
  );
}

function FindingCard({ finding }) {
  return (
    <div style={{
      border: "1px solid #e2e8f0", borderRadius: "8px", padding: "16px",
      marginBottom: "10px", backgroundColor: "#fafafa"
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
        <SeverityBadge severity={finding.severity} />
        <strong style={{ fontSize: "14px" }}>{finding.issue}</strong>
      </div>
      <p style={{ margin: "0 0 6px 0", fontSize: "13px", color: "#444" }}>{finding.detail}</p>
      <p style={{ margin: 0, fontSize: "13px", color: "#2563eb" }}>💡 {finding.recommendation}</p>
    </div>
  );
}

function AuthScreen({ onAuth }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit() {
    setLoading(true);
    setError(null);
    const endpoint = mode === "login" ? "/login" : "/register";
    try {
      const res = await fetch(`http://localhost:8000${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Something went wrong");
      if (mode === "login") {
        onAuth(data.access_token, username);
      } else {
        setMode("login");
        setUsername("");
        setPassword("");
        setError("Registered successfully — please log in");
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{ minHeight: "100vh", backgroundColor: "#f0f4f8", fontFamily: "system-ui, sans-serif", display: "flex", flexDirection: "column" }}>
      <div style={{ backgroundColor: "#0f172a", padding: "20px 40px", display: "flex", alignItems: "center", gap: "12px" }}>
        <span style={{ fontSize: "24px" }}>🛡️</span>
        <div>
          <h1 style={{ margin: 0, color: "white", fontSize: "20px", fontWeight: "700" }}>PolicyGuard</h1>
          <p style={{ margin: 0, color: "#94a3b8", fontSize: "13px" }}>AI-Powered IAM Policy Auditor</p>
        </div>
      </div>
      <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center" }}>
        <div style={{ backgroundColor: "white", borderRadius: "12px", padding: "32px", width: "360px", boxShadow: "0 1px 3px rgba(0,0,0,0.1)" }}>
          <h2 style={{ margin: "0 0 24px 0", fontSize: "18px", fontWeight: "600" }}>
            {mode === "login" ? "Sign in to PolicyGuard" : "Create an account"}
          </h2>
          <input
            placeholder="Username"
            value={username}
            onChange={e => setUsername(e.target.value)}
            style={{ width: "100%", padding: "10px 12px", borderRadius: "8px", border: "1px solid #e2e8f0", fontSize: "14px", marginBottom: "12px", boxSizing: "border-box" }}
          />
          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            style={{ width: "100%", padding: "10px 12px", borderRadius: "8px", border: "1px solid #e2e8f0", fontSize: "14px", marginBottom: "12px", boxSizing: "border-box" }}
          />
          {error && <p style={{ color: mode === "register" && error.includes("successfully") ? "#006600" : "#cc0000", fontSize: "13px", marginBottom: "12px" }}>{error}</p>}
          <button
            onClick={handleSubmit}
            disabled={loading}
            style={{ width: "100%", backgroundColor: loading ? "#94a3b8" : "#0f172a", color: "white", border: "none", borderRadius: "8px", padding: "10px", fontSize: "14px", fontWeight: "600", cursor: loading ? "not-allowed" : "pointer", marginBottom: "16px" }}
          >
            {loading ? "Please wait..." : mode === "login" ? "Sign In" : "Register"}
          </button>
          <p style={{ margin: 0, fontSize: "13px", color: "#64748b", textAlign: "center" }}>
            {mode === "login" ? "Don't have an account? " : "Already have an account? "}
            <span onClick={() => { setMode(mode === "login" ? "register" : "login"); setError(null); }}
              style={{ color: "#2563eb", cursor: "pointer", fontWeight: "600" }}>
              {mode === "login" ? "Register" : "Sign in"}
            </span>
          </p>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState(null);
  const [username, setUsername] = useState(null);
  const [policy, setPolicy] = useState(SAMPLE_POLICY);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  function handleAuth(token, username) {
    setToken(token);
    setUsername(username);
  }

  function handleLogout() {
    setToken(null);
    setUsername(null);
    setResult(null);
  }

  async function analyzePolicy() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const parsed = JSON.parse(policy);
      const response = await fetch("http://localhost:8000/audit", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${token}`
        },
        body: JSON.stringify({ policy: parsed })
      });
      if (response.status === 401) {
        handleLogout();
        return;
      }
      if (!response.ok) throw new Error("Server error");
      const data = await response.json();
      setResult(data);
    } catch (e) {
      if (e instanceof SyntaxError) {
        setError("Invalid JSON — please check your policy format.");
      } else {
        setError("Something went wrong. Make sure the backend is running.");
      }
    } finally {
      setLoading(false);
    }
  }

  if (!token) return <AuthScreen onAuth={handleAuth} />;

  return (
    <div style={{ minHeight: "100vh", backgroundColor: "#f0f4f8", fontFamily: "system-ui, sans-serif" }}>
      <div style={{ backgroundColor: "#0f172a", padding: "20px 40px", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <span style={{ fontSize: "24px" }}>🛡️</span>
          <div>
            <h1 style={{ margin: 0, color: "white", fontSize: "20px", fontWeight: "700" }}>PolicyGuard</h1>
            <p style={{ margin: 0, color: "#94a3b8", fontSize: "13px" }}>AI-Powered IAM Policy Auditor</p>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <span style={{ color: "#94a3b8", fontSize: "13px" }}>Signed in as <strong style={{ color: "white" }}>{username}</strong></span>
          <button onClick={handleLogout} style={{ backgroundColor: "transparent", border: "1px solid #475569", color: "#94a3b8", borderRadius: "6px", padding: "6px 14px", fontSize: "13px", cursor: "pointer" }}>
            Sign Out
          </button>
        </div>
      </div>

      <div style={{ maxWidth: "900px", margin: "0 auto", padding: "40px 20px" }}>
        <div style={{ backgroundColor: "white", borderRadius: "12px", padding: "24px", marginBottom: "24px", boxShadow: "0 1px 3px rgba(0,0,0,0.1)" }}>
          <h2 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: "600" }}>Paste IAM Policy JSON</h2>
          <textarea
            value={policy}
            onChange={e => setPolicy(e.target.value)}
            style={{ width: "100%", height: "200px", fontFamily: "monospace", fontSize: "13px", border: "1px solid #e2e8f0", borderRadius: "8px", padding: "12px", resize: "vertical", boxSizing: "border-box", backgroundColor: "#f8fafc" }}
          />
          {error && <p style={{ color: "#cc0000", fontSize: "13px", marginTop: "8px" }}>{error}</p>}
          <button
            onClick={analyzePolicy}
            disabled={loading}
            style={{ marginTop: "12px", backgroundColor: loading ? "#94a3b8" : "#0f172a", color: "white", border: "none", borderRadius: "8px", padding: "10px 24px", fontSize: "14px", fontWeight: "600", cursor: loading ? "not-allowed" : "pointer" }}
          >
            {loading ? "Analyzing..." : "Analyze Policy"}
          </button>
        </div>

        {result && (
          <>
            <div style={{ backgroundColor: "white", borderRadius: "12px", padding: "24px", marginBottom: "24px", boxShadow: "0 1px 3px rgba(0,0,0,0.1)" }}>
              <h2 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: "600" }}>
                Findings <span style={{ color: "#cc0000" }}>({result.findings_count})</span>
              </h2>
              {result.findings.map((f, i) => <FindingCard key={i} finding={f} />)}
            </div>

            <div style={{ backgroundColor: "white", borderRadius: "12px", padding: "24px", marginBottom: "24px", boxShadow: "0 1px 3px rgba(0,0,0,0.1)" }}>
              <h2 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: "600" }}>🤖 AI Security Analysis</h2>
              <div style={{ fontSize: "14px", lineHeight: "1.7", color: "#334155" }}>
                <ReactMarkdown>{result.explanation}</ReactMarkdown>
              </div>
            </div>

            <div style={{ backgroundColor: "white", borderRadius: "12px", padding: "24px", boxShadow: "0 1px 3px rgba(0,0,0,0.1)" }}>
              <h2 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: "600" }}>✅ Least-Privilege Rewrite</h2>
              <pre style={{ backgroundColor: "#0f172a", color: "#e2e8f0", padding: "16px", borderRadius: "8px", fontSize: "13px", overflowX: "auto", whiteSpace: "pre-wrap" }}>
                {result.rewritten_policy}
              </pre>
            </div>
          </>
        )}
      </div>
    </div>
  );
}