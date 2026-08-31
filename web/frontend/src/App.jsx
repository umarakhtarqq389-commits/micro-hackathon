import React, { useState } from "react";

const API_BASE = "http://localhost:8000";

const SEVERITY_STYLES = {
  critical: { bg: "#3a0d12", border: "#e5484d", label: "#ff8a8f" },
  high: { bg: "#3a1f0d", border: "#f2994a", label: "#ffb877" },
  medium: { bg: "#0d2a3a", border: "#4aa3f2", label: "#7cc4ff" },
  low: { bg: "#0d3a1f", border: "#4af26e", label: "#7cffa0" },
};

const SAMPLE_CODE = `import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
    cursor.execute(query)
    user = cursor.fetchone()
    return {"ok": bool(user)}
`;

function Finding({ f }) {
  const style = SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.medium;
  return (
    <div
      style={{
        background: style.bg,
        border: `1px solid ${style.border}`,
        borderRadius: 6,
        padding: "14px 16px",
        marginBottom: 12,
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
        <span style={{ fontWeight: 700, color: style.label, letterSpacing: 0.5, fontSize: 12, textTransform: "uppercase" }}>
          {f.severity} · {f.vulnerability_type}
        </span>
        <span style={{ color: "#8a8f98", fontSize: 12, fontFamily: "monospace" }}>line {f.line}</span>
      </div>
      <p style={{ color: "#d7d9dd", fontSize: 14, margin: "4px 0" }}>{f.explanation}</p>
      <p style={{ color: "#9aa0a6", fontSize: 13, margin: "4px 0", fontStyle: "italic" }}>
        Exploit: {f.exploit_scenario}
      </p>
      <p style={{ color: "#7cffa0", fontSize: 13, margin: "8px 0 4px" }}>Fix: {f.suggested_fix}</p>
      <pre
        style={{
          background: "#0a0c10",
          padding: "8px 10px",
          borderRadius: 4,
          fontSize: 12.5,
          color: "#c6cad1",
          overflowX: "auto",
          marginTop: 8,
        }}
      >
        {f.code_snippet}
      </pre>
    </div>
  );
}

export default function App() {
  const [filename, setFilename] = useState("snippet.py");
  const [code, setCode] = useState(SAMPLE_CODE);
  const [mode, setMode] = useState("both");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const runScan = async () => {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/scan-snippet`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename, code, mode }),
      });
      if (!res.ok) throw new Error(`Server returned ${res.status}`);
      const data = await res.json();
      setResult(data);
    } catch (e) {
      setError(e.message + " — is the backend running at " + API_BASE + "?");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "#0a0c10",
        color: "#e6e8eb",
        fontFamily: "'Inter', -apple-system, sans-serif",
        padding: "32px 24px",
      }}
    >
      <div style={{ maxWidth: 960, margin: "0 auto" }}>
        <div style={{ marginBottom: 28 }}>
          <div style={{ fontFamily: "monospace", color: "#4af26e", fontSize: 13, marginBottom: 6 }}>
            $ ai-security-auditor
          </div>
          <h1 style={{ fontSize: 28, fontWeight: 800, margin: 0 }}>AI Security Vulnerability Auditor</h1>
          <p style={{ color: "#9aa0a6", marginTop: 8, fontSize: 15 }}>
            Paste code below. The agent reads it like a security reviewer would — data flow, not just keywords.
          </p>
        </div>

        <div style={{ display: "flex", gap: 12, marginBottom: 12 }}>
          <input
            value={filename}
            onChange={(e) => setFilename(e.target.value)}
            placeholder="filename.py / .js / .jsx"
            style={{
              background: "#14171c",
              border: "1px solid #23262c",
              borderRadius: 6,
              padding: "8px 12px",
              color: "#e6e8eb",
              fontFamily: "monospace",
              fontSize: 13,
              width: 220,
            }}
          />
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            style={{
              background: "#14171c",
              border: "1px solid #23262c",
              borderRadius: 6,
              padding: "8px 12px",
              color: "#e6e8eb",
              fontSize: 13,
            }}
          >
            <option value="both">Agent + Baseline</option>
            <option value="agent">Agent only</option>
            <option value="baseline">Baseline only</option>
          </select>
          <button
            onClick={runScan}
            disabled={loading}
            style={{
              background: loading ? "#23262c" : "#4af26e",
              color: loading ? "#8a8f98" : "#0a0c10",
              border: "none",
              borderRadius: 6,
              padding: "8px 20px",
              fontWeight: 700,
              fontSize: 13,
              cursor: loading ? "default" : "pointer",
            }}
          >
            {loading ? "Scanning…" : "Run Scan"}
          </button>
        </div>

        <textarea
          value={code}
          onChange={(e) => setCode(e.target.value)}
          spellCheck={false}
          style={{
            width: "100%",
            height: 260,
            background: "#0e1015",
            border: "1px solid #23262c",
            borderRadius: 8,
            padding: 16,
            color: "#d7d9dd",
            fontFamily: "monospace",
            fontSize: 13.5,
            lineHeight: 1.5,
            resize: "vertical",
            boxSizing: "border-box",
          }}
        />

        {error && (
          <div style={{ marginTop: 16, color: "#ff8a8f", fontSize: 14 }}>{error}</div>
        )}

        {result && (
          <div style={{ marginTop: 28 }}>
            {result.agent && (
              <div style={{ marginBottom: 28 }}>
                <h3 style={{ fontSize: 16, color: "#7cffa0", marginBottom: 12 }}>
                  Agent findings ({result.agent.length})
                </h3>
                {result.agent.length === 0 ? (
                  <p style={{ color: "#9aa0a6", fontSize: 14 }}>No real vulnerabilities found.</p>
                ) : (
                  result.agent.map((f, i) => <Finding key={i} f={f} />)
                )}
              </div>
            )}

            {result.baseline && (
              <div>
                <h3 style={{ fontSize: 16, color: "#9aa0a6", marginBottom: 12 }}>
                  Baseline pattern matches ({result.baseline.length})
                </h3>
                {result.baseline.length === 0 ? (
                  <p style={{ color: "#9aa0a6", fontSize: 14 }}>No pattern matches.</p>
                ) : (
                  result.baseline.map((f, i) => (
                    <div
                      key={i}
                      style={{
                        border: "1px dashed #3a3f47",
                        borderRadius: 6,
                        padding: "10px 14px",
                        marginBottom: 8,
                        fontSize: 13,
                        color: "#b0b5bb",
                      }}
                    >
                      [{f.severity}] {f.rule_id} — line {f.line}: {f.message}
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
