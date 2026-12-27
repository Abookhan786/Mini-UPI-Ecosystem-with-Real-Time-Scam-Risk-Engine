import React, { useEffect, useState } from "react";
import { apiFetch, formatRupees, pct } from "./api";

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("analyst_token") || "");
  const [user, setUser] = useState(null);
  const [username, setUsername] = useState("analyst");
  const [password, setPassword] = useState("Analyst@123");
  const [error, setError] = useState("");

  const [tab, setTab] = useState("queue");
  const [flagged, setFlagged] = useState([]);
  const [metrics, setMetrics] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [reputations, setReputations] = useState([]);

  const [tierFilter, setTierFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [selected, setSelected] = useState(null);
  const [notes, setNotes] = useState("");

  async function loadAll(tok = token) {
    if (!tok) return;
    try {
      const me = await apiFetch("/api/auth/me", {}, tok);
      if (me.role !== "analyst") {
        setError("Account does not have analyst role");
        logout();
        return;
      }
      setUser(me);
      const qParams = new URLSearchParams();
      if (tierFilter) qParams.set("tier", tierFilter);
      if (statusFilter) qParams.set("analyst_status", statusFilter);
      const [fl, met, logs, reps] = await Promise.all([
        apiFetch(`/api/analyst/flagged?${qParams.toString()}`, {}, tok),
        apiFetch("/api/analyst/metrics", {}, tok),
        apiFetch("/api/analyst/audit-logs?limit=100", {}, tok),
        apiFetch("/api/analyst/reputation", {}, tok),
      ]);
      setFlagged(fl);
      setMetrics(met);
      setAuditLogs(logs);
      setReputations(reps);
    } catch (e) {
      if (e.status === 401 || e.status === 403) logout();
      else setError(e.message);
    }
  }

  useEffect(() => {
    if (token) loadAll(token);
  }, [token, tierFilter, statusFilter]);

  function logout() {
    localStorage.removeItem("analyst_token");
    setToken("");
    setUser(null);
  }

  async function handleLogin(e) {
    e.preventDefault();
    setError("");
    try {
      const res = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      if (res.user.role !== "analyst") {
        setError("Only analyst accounts can sign in here.");
        return;
      }
      localStorage.setItem("analyst_token", res.access_token);
      setToken(res.access_token);
      setUser(res.user);
    } catch (e2) {
      setError(e2.message);
    }
  }

  async function submitDecision(paymentId, decision) {
    setError("");
    try {
      const updated = await apiFetch(
        `/api/analyst/payments/${paymentId}/decision`,
        {
          method: "POST",
          body: JSON.stringify({ decision, notes }),
        },
        token
      );
      setSelected(updated);
      setNotes("");
      await loadAll();
    } catch (e) {
      setError(e.message);
    }
  }

  if (!token || !user) {
    return (
      <div className="container" style={{ maxWidth: 420, marginTop: 60 }}>
        <div className="card">
          <div className="brand" style={{ marginBottom: 14 }}>
            <span className="badge">SOC</span>
            <span>UPI Risk Analyst Console</span>
          </div>
          {error && <div className="alert-error">{error}</div>}
          <form onSubmit={handleLogin}>
            <div style={{ marginBottom: 10 }}>
              <div className="muted" style={{ marginBottom: 4 }}>Analyst Username</div>
              <input style={{ width: "100%" }} value={username} onChange={(e) => setUsername(e.target.value)} required />
            </div>
            <div style={{ marginBottom: 14 }}>
              <div className="muted" style={{ marginBottom: 4 }}>Password</div>
              <input type="password" style={{ width: "100%" }} value={password} onChange={(e) => setPassword(e.target.value)} required />
            </div>
            <button className="btn btn-primary" style={{ width: "100%", padding: 10 }}>
              Sign In to Operations Console
            </button>
          </form>
          <div className="muted" style={{ marginTop: 10 }}>
            Demo credentials: <code>analyst</code> / <code>Analyst@123</code>
          </div>
        </div>
      </div>
    );
  }

  const live = metrics?.live_payments;
  const sim = metrics?.latest_simulation;

  return (
    <div className="container">
      <div className="topbar">
        <div className="brand">
          <span className="badge">FRAUD OPS</span>
          <span>MiniPay Risk Analyst Dashboard</span>
        </div>
        <div className="row">
          <span className="muted">{user.full_name}</span>
          <button className="btn btn-secondary" onClick={() => loadAll()}>Refresh</button>
          <button className="btn btn-secondary" onClick={logout}>Sign Out</button>
        </div>
      </div>

      {error && <div className="alert-error">{error}</div>}

      {live && (
        <div className="grid-4">
          <div className="card">
            <div className="muted">Total Scored Transfers</div>
            <div className="stat-value">{live.total.toLocaleString()}</div>
          </div>
          <div className="card">
            <div className="muted">Pending Analyst Review</div>
            <div className="stat-value" style={{ color: "var(--warning)" }}>{live.pending_review.toLocaleString()}</div>
          </div>
          <div className="card">
            <div className="muted">Cooling-Off Holds</div>
            <div className="stat-value" style={{ color: "var(--high)" }}>{live.cooling_off.toLocaleString()}</div>
          </div>
          <div className="card">
            <div className="muted">Critical Blocks</div>
            <div className="stat-value" style={{ color: "var(--danger)" }}>{live.blocked.toLocaleString()}</div>
          </div>
        </div>
      )}

      <div className="tabs">
        <button className={`tab-btn ${tab === "queue" ? "active" : ""}`} onClick={() => setTab("queue")}>
          Flagged Payments ({flagged.length})
        </button>
        <button className={`tab-btn ${tab === "metrics" ? "active" : ""}`} onClick={() => setTab("metrics")}>
          Phase 1 vs Phase 2 Metrics
        </button>
        <button className={`tab-btn ${tab === "audit" ? "active" : ""}`} onClick={() => setTab("audit")}>
          Audit Logs & Reputation
        </button>
      </div>

      {tab === "queue" && (
        <div className="grid-2" style={{ gridTemplateColumns: selected ? "1.6fr 1fr" : "1fr" }}>
          <div className="card">
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>Flagged Transfer Queue</h3>
              <div className="row">
                <select value={tierFilter} onChange={(e) => setTierFilter(e.target.value)}>
                  <option value="">All Tiers</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
                <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                  <option value="">All Review States</option>
                  <option value="PENDING_REVIEW">PENDING_REVIEW</option>
                  <option value="CONFIRMED_SCAM">CONFIRMED_SCAM</option>
                  <option value="APPROVED">APPROVED</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                </select>
              </div>
            </div>

            <table>
              <thead>
                <tr>
                  <th>Txn</th>
                  <th>Payer → Payee</th>
                  <th>Amount</th>
                  <th>Score (R / ML)</th>
                  <th>Status</th>
                  <th>Review</th>
                </tr>
              </thead>
              <tbody>
                {flagged.map((p) => (
                  <tr
                    key={p.id}
                    style={{ cursor: "pointer", background: selected?.id === p.id ? "rgba(99,102,241,0.12)" : "transparent" }}
                    onClick={() => setSelected(p)}
                  >
                    <td>
                      <code>{p.id.slice(0, 12)}</code>
                      <div className="muted">{p.risk_latency_ms} ms</div>
                    </td>
                    <td>
                      <div>{p.payer_vpa}</div>
                      <div className="muted">→ {p.payee_vpa}</div>
                    </td>
                    <td>{formatRupees(p.amount_paise)}</td>
                    <td>
                      <span className={`pill pill-${p.risk_tier}`}>{p.risk_tier} {p.risk_score}</span>
                      <div className="muted">R:{p.rules_score} · XGB:{p.ml_score}</div>
                    </td>
                    <td>{p.status}</td>
                    <td>
                      <span className={`pill pill-${p.analyst_status}`}>{p.analyst_status}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selected && (
            <div className="card">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <h3 style={{ margin: 0 }}>Case Inspection</h3>
                <button className="btn btn-secondary" onClick={() => setSelected(null)}>Close</button>
              </div>
              <p className="muted">ID: <code>{selected.id}</code></p>
              <p>
                <strong>{selected.payer_vpa}</strong> → <strong>{selected.payee_vpa}</strong> ({selected.payee_name})<br />
                Amount: <strong>{formatRupees(selected.amount_paise)}</strong> · Flow Status: <strong>{selected.status}</strong>
              </p>
              <div>
                <div className="muted">Scores</div>
                <strong>Combined: {selected.risk_score}/100 ({selected.risk_tier})</strong> · Rules: {selected.rules_score} · XGBoost: {selected.ml_score}
              </div>
              <div style={{ marginTop: 10 }}>
                <div className="muted">Reason Codes</div>
                <div>
                  {(selected.reason_codes || []).map((r) => (
                    <span className="chip" key={r}>{r}</span>
                  ))}
                </div>
              </div>
              <div style={{ marginTop: 10 }}>
                <div className="muted">Captured Signal Snapshot</div>
                <pre style={{ background: "var(--surface-2)", padding: 10, borderRadius: 8, fontSize: "0.76rem", overflowX: "auto" }}>
                  {JSON.stringify(selected.signal_snapshot, null, 2)}
                </pre>
              </div>

              <div style={{ marginTop: 12 }}>
                <div className="muted" style={{ marginBottom: 4 }}>Analyst Decision Notes</div>
                <input
                  style={{ width: "100%", marginBottom: 10 }}
                  placeholder="Add investigation notes..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
                <div className="row">
                  <button className="btn btn-danger" onClick={() => submitDecision(selected.id, "CONFIRMED_SCAM")}>
                    Confirm Scam
                  </button>
                  <button className="btn btn-success" onClick={() => submitDecision(selected.id, "APPROVED")}>
                    Approve
                  </button>
                  <button className="btn btn-secondary" onClick={() => submitDecision(selected.id, "FALSE_POSITIVE")}>
                    False Positive
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "metrics" && (
        <div>
          {!sim ? (
            <div className="card">
              <h3 style={{ marginTop: 0 }}>No Simulator Benchmark Run Recorded Yet</h3>
              <p className="muted">
                Run the 10k+ transfer scam simulator (<code>docker compose run --rm simulator</code>) to populate Phase 1 (Weighted Rules) vs Phase 2 (XGBoost) precision, recall, FPR, and friction metrics here.
              </p>
            </div>
          ) : (
            <>
              <div className="card">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <div>
                    <h3 style={{ margin: 0 }}>Latest 10k+ Full-Flow Scam Simulation</h3>
                    <div className="muted">
                      Total Transfers: <strong>{sim.total_transfers.toLocaleString()}</strong> · Normal: {sim.normal_transfers.toLocaleString()} · Scams: {sim.scam_transfers.toLocaleString()}
                    </div>
                  </div>
                  <div>
                    <span className="chip">Avg Latency: {sim.avg_latency_ms} ms</span>
                    <span className="chip">p99 Latency: {sim.p99_latency_ms} ms</span>
                  </div>
                </div>
              </div>

              <div className="grid-2">
                <div className="card">
                  <h3 style={{ marginTop: 0 }}>Phase 1: Weighted Rules</h3>
                  <table>
                    <tbody>
                      <tr><th>Precision</th><td><strong>{pct(sim.rules_metrics.precision)}</strong></td></tr>
                      <tr><th>Recall</th><td><strong>{pct(sim.rules_metrics.recall)}</strong></td></tr>
                      <tr><th>F1 Score</th><td>{pct(sim.rules_metrics.f1)}</td></tr>
                      <tr><th>False-Positive Rate</th><td>{pct(sim.rules_metrics.false_positive_rate)}</td></tr>
                      <tr><th>Friction Share (Warn+Hold+Block)</th><td>{pct(sim.rules_metrics.friction_share)}</td></tr>
                      <tr><th>TP / FP / TN / FN</th><td>{sim.rules_metrics.tp} / {sim.rules_metrics.fp} / {sim.rules_metrics.tn} / {sim.rules_metrics.fn}</td></tr>
                    </tbody>
                  </table>
                </div>

                <div className="card">
                  <h3 style={{ marginTop: 0 }}>Phase 2: XGBoost Model</h3>
                  <table>
                    <tbody>
                      <tr><th>Precision</th><td><strong>{pct(sim.xgboost_metrics.precision)}</strong></td></tr>
                      <tr><th>Recall</th><td><strong>{pct(sim.xgboost_metrics.recall)}</strong></td></tr>
                      <tr><th>F1 Score</th><td>{pct(sim.xgboost_metrics.f1)}</td></tr>
                      <tr><th>False-Positive Rate</th><td>{pct(sim.xgboost_metrics.false_positive_rate)}</td></tr>
                      <tr><th>Friction Share (Warn+Hold+Block)</th><td>{pct(sim.xgboost_metrics.friction_share)}</td></tr>
                      <tr><th>TP / FP / TN / FN</th><td>{sim.xgboost_metrics.tp} / {sim.xgboost_metrics.fp} / {sim.xgboost_metrics.tn} / {sim.xgboost_metrics.fn}</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="card">
                <h3 style={{ marginTop: 0 }}>Detection Recall by Scam Type</h3>
                <table>
                  <thead>
                    <tr>
                      <th>Scam Type</th>
                      <th>Volume</th>
                      <th>Phase 1 Rules Recall</th>
                      <th>Phase 2 XGBoost Recall</th>
                      <th>Hybrid Recall</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(sim.scam_breakdown || {}).map(([stype, vals]) => (
                      <tr key={stype}>
                        <td><code>{stype}</code></td>
                        <td>{vals.count}</td>
                        <td>{pct(vals.rules_recall)}</td>
                        <td>{pct(vals.xgboost_recall)}</td>
                        <td><strong>{pct(vals.hybrid_recall)}</strong></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {tab === "audit" && (
        <div className="grid-2">
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Decision Audit Logs</h3>
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Payment</th>
                  <th>Score</th>
                  <th>Reasons</th>
                  <th>Actor</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((l) => (
                  <tr key={l.id}>
                    <td><strong>{l.event_type}</strong></td>
                    <td><code>{l.payment_id || "—"}</code></td>
                    <td>{l.risk_score != null ? `${l.risk_score} (${l.risk_tier})` : "—"}</td>
                    <td>
                      {(l.reason_codes || []).map((r) => (
                        <span className="chip" key={r}>{r}</span>
                      ))}
                    </td>
                    <td>{l.actor}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card">
            <h3 style={{ marginTop: 0 }}>Payee Scam Reputation Ledger</h3>
            <table>
              <thead>
                <tr>
                  <th>VPA</th>
                  <th>Reports</th>
                  <th>Flagged</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                {reputations.map((r) => (
                  <tr key={r.vpa}>
                    <td><code>{r.vpa}</code></td>
                    <td><strong>{r.scam_reports_count}</strong></td>
                    <td>{r.flagged_by_analyst ? <span className="pill pill-CRITICAL">FLAGGED</span> : "—"}</td>
                    <td className="muted">{r.notes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

