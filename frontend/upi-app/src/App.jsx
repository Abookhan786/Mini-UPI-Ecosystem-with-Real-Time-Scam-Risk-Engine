import React, { useEffect, useState } from "react";
import { apiFetch, formatRupees } from "./api";

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("upi_token") || "");
  const [user, setUser] = useState(null);
  const [authMode, setAuthMode] = useState("login");
  const [tab, setTab] = useState("pay");
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  // Login / Register state
  const [username, setUsername] = useState("arjun");
  const [password, setPassword] = useState("Pass@1234");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [bankCode, setBankCode] = useState("BANKA");
  const [regPin, setRegPin] = useState("1234");

  // Payees & History
  const [payees, setPayees] = useState([]);
  const [newPayeeVpa, setNewPayeeVpa] = useState("");
  const [history, setHistory] = useState([]);

  // Payment flow state
  const [payeeVpa, setPayeeVpa] = useState("");
  const [amountRupees, setAmountRupees] = useState("250");
  const [note, setNote] = useState("");
  const [validatedVpa, setValidatedVpa] = useState(null);
  const [activePayment, setActivePayment] = useState(null);
  const [upiPin, setUpiPin] = useState("");
  const [coolingRemaining, setCoolingRemaining] = useState(0);

  // Risk simulation controls
  const [onACall, setOnACall] = useState(false);
  const [useNewDevice, setUseNewDevice] = useState(false);
  const [oddHour, setOddHour] = useState(false);
  const [simCreditFail, setSimCreditFail] = useState(false);
  const [loading, setLoading] = useState(false);

  async function refreshProfile(tok = token) {
    if (!tok) return;
    try {
      const me = await apiFetch("/api/auth/me", {}, tok);
      setUser(me);
      const [pList, hList] = await Promise.all([
        apiFetch("/api/vpa/payees", {}, tok),
        apiFetch("/api/payments", {}, tok),
      ]);
      setPayees(pList);
      setHistory(hList);
    } catch (e) {
      if (e.status === 401) {
        logout();
      }
    }
  }

  useEffect(() => {
    if (token) refreshProfile(token);
  }, [token]);

  // Cooling-off countdown timer
  useEffect(() => {
    if (!activePayment || activePayment.status !== "COOLING_OFF") {
      setCoolingRemaining(0);
      return;
    }
    const target = activePayment.cooling_off_until ? Date.parse(activePayment.cooling_off_until) : 0;
    const tick = () => {
      const rem = Math.max(0, Math.ceil((target - Date.now()) / 1000));
      setCoolingRemaining(rem);
    };
    tick();
    const id = setInterval(tick, 500);
    return () => clearInterval(id);
  }, [activePayment]);

  function logout() {
    localStorage.removeItem("upi_token");
    setToken("");
    setUser(null);
    setActivePayment(null);
    setValidatedVpa(null);
  }

  async function handleAuth(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      let res;
      if (authMode === "login") {
        res = await apiFetch("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username, password }),
        });
      } else {
        res = await apiFetch("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({
            username,
            email,
            full_name: fullName,
            password,
            bank_code: bankCode,
            upi_pin: regPin,
            device_id: `web-${username}-1`,
          }),
        });
      }
      localStorage.setItem("upi_token", res.access_token);
      setToken(res.access_token);
      setUser(res.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleValidateVpa() {
    setError("");
    setInfo("");
    setValidatedVpa(null);
    setLoading(true);
    try {
      const res = await apiFetch(
        "/api/vpa/validate",
        { method: "POST", body: JSON.stringify({ vpa: payeeVpa.trim() }) },
        token
      );
      if (!res.valid) {
        setError(res.reason || "Invalid VPA");
      } else {
        setValidatedVpa(res);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleInitiatePayment(e) {
    e.preventDefault();
    setError("");
    setInfo("");
    const paise = Math.round(parseFloat(amountRupees) * 100);
    if (!paise || paise <= 0) {
      setError("Enter a valid positive amount");
      return;
    }
    setLoading(true);
    try {
      const deviceId = useNewDevice
        ? `unrecognized-dev-${Date.now().toString().slice(-4)}`
        : user?.known_devices?.[0] || "web-device-1";
      const idemKey = `ui-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const p = await apiFetch(
        "/api/payments/initiate",
        {
          method: "POST",
          headers: { "Idempotency-Key": idemKey },
          body: JSON.stringify({
            payee_vpa: payeeVpa.trim(),
            amount_paise: paise,
            note: note || null,
            device_id: deviceId,
            on_a_call: onACall,
            tx_hour: oddHour ? 2 : 14,
            idempotency_key: idemKey,
          }),
        },
        token
      );
      setActivePayment(p);
      setUpiPin("");
      refreshProfile();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleAckWarning() {
    setError("");
    setLoading(true);
    try {
      const p = await apiFetch(
        `/api/payments/${activePayment.id}/acknowledge-warning`,
        { method: "POST" },
        token
      );
      setActivePayment(p);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleExecutePayment(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const p = await apiFetch(
        `/api/payments/${activePayment.id}/execute`,
        {
          method: "POST",
          body: JSON.stringify({
            upi_pin: upiPin,
            simulate_credit_failure: simCreditFail,
          }),
        },
        token
      );
      setActivePayment(p);
      await refreshProfile();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleCancelPayment() {
    if (!activePayment) return;
    setError("");
    setLoading(true);
    try {
      const p = await apiFetch(
        `/api/payments/${activePayment.id}/cancel`,
        { method: "POST" },
        token
      );
      setActivePayment(p);
      await refreshProfile();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleCheckStatus(paymentId) {
    setError("");
    try {
      const p = await apiFetch(`/api/payments/${paymentId}/status`, {}, token);
      if (activePayment?.id === paymentId) setActivePayment(p);
      setHistory((prev) => prev.map((x) => (x.id === paymentId ? p : x)));
      setInfo(`Txn ${paymentId}: ${p.status}${p.switch_rrn ? ` (RRN ${p.switch_rrn})` : ""}`);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleReportScam(paymentId) {
    setError("");
    try {
      const p = await apiFetch(
        `/api/payments/${paymentId}/report-scam`,
        { method: "POST", body: JSON.stringify({ reason: "User reported suspected scam from UPI app" }) },
        token
      );
      if (activePayment?.id === paymentId) setActivePayment(p);
      setInfo(`Reported ${p.payee_vpa} for analyst review.`);
      await refreshProfile();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleAddPayee(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      await apiFetch(
        "/api/vpa/payees",
        { method: "POST", body: JSON.stringify({ vpa: newPayeeVpa.trim() }) },
        token
      );
      setNewPayeeVpa("");
      await refreshProfile();
      setInfo("Payee verified via Switch and saved!");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleDeletePayee(id) {
    setError("");
    try {
      await apiFetch(`/api/vpa/payees/${id}`, { method: "DELETE" }, token);
      await refreshProfile();
    } catch (err) {
      setError(err.message);
    }
  }

  function resetPayFlow() {
    setActivePayment(null);
    setValidatedVpa(null);
    setUpiPin("");
    setError("");
    setInfo("");
  }

  if (!token || !user) {
    return (
      <div className="app-shell">
        <div className="header">
          <div className="brand">
            <span className="brand-badge">UPI</span>
            <span>MiniPay Consumer App</span>
          </div>
        </div>
        <div className="card">
          <div className="nav-tabs" style={{ gridTemplateColumns: "1fr 1fr" }}>
            <button
              className={`tab-btn ${authMode === "login" ? "active" : ""}`}
              onClick={() => { setAuthMode("login"); setError(""); }}
            >
              Sign In
            </button>
            <button
              className={`tab-btn ${authMode === "register" ? "active" : ""}`}
              onClick={() => { setAuthMode("register"); setError(""); }}
            >
              Register VPA
            </button>
          </div>
          {error && <div className="alert alert-error">{error}</div>}
          <form onSubmit={handleAuth}>
            <label>Username</label>
            <input value={username} onChange={(e) => setUsername(e.target.value)} required />
            {authMode === "register" && (
              <>
                <label>Full Name</label>
                <input value={fullName} onChange={(e) => setFullName(e.target.value)} required />
                <label>Email</label>
                <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
                <label>Select Bank</label>
                <select value={bankCode} onChange={(e) => setBankCode(e.target.value)}>
                  <option value="BANKA">Mock Bank A (@banka)</option>
                  <option value="BANKB">Mock Bank B (@bankb)</option>
                </select>
                <label>Create 4-6 Digit UPI PIN</label>
                <input
                  type="password"
                  value={regPin}
                  onChange={(e) => setRegPin(e.target.value)}
                  pattern="\d{4,6}"
                  required
                />
              </>
            )}
            <label>Password</label>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <button className="btn btn-primary" disabled={loading}>
              {loading ? "Please wait..." : authMode === "login" ? "Sign In" : "Create Account & VPA"}
            </button>
          </form>
          {authMode === "login" && (
            <div className="muted" style={{ marginTop: 12 }}>
              Demo accounts (Password: <code>Pass@1234</code>, UPI PIN: <code>1234</code>):<br />
              <code>arjun</code> (Bank A) · <code>neha</code> (Bank B)
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <div className="header">
        <div className="brand">
          <span className="brand-badge">UPI</span>
          <span>MiniPay</span>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={logout}>
          Sign out
        </button>
      </div>

      <div className="card balance-card">
        <div className="space-between">
          <div>
            <div className="muted">{user.full_name}</div>
            <div style={{ fontWeight: 600 }}>{user.vpa}</div>
          </div>
          <span className="pill pill-LOW">{user.bank_code}</span>
        </div>
        <div className="balance-amount">{formatRupees(user.balance_paise)}</div>
        <div className="muted">
          Avg payment norm: {formatRupees(user.avg_tx_amount_paise)} · Known device: {user.known_devices?.[0]}
        </div>
      </div>

      <div className="nav-tabs">
        <button className={`tab-btn ${tab === "pay" ? "active" : ""}`} onClick={() => setTab("pay")}>
          Pay
        </button>
        <button className={`tab-btn ${tab === "payees" ? "active" : ""}`} onClick={() => setTab("payees")}>
          Payees ({payees.length})
        </button>
        <button className={`tab-btn ${tab === "history" ? "active" : ""}`} onClick={() => setTab("history")}>
          History ({history.length})
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-ok">{info}</div>}

      {tab === "pay" && (
        <div className="card">
          {!activePayment ? (
            <form onSubmit={handleInitiatePayment}>
              <div className="space-between">
                <h3 style={{ margin: 0 }}>Send Money via UPI</h3>
                <span className="muted">Real-time Risk Guard</span>
              </div>

              <label>Payee VPA</label>
              <div className="row">
                <input
                  placeholder="e.g. neha@bankb or scam.officer@bankb"
                  value={payeeVpa}
                  onChange={(e) => { setPayeeVpa(e.target.value); setValidatedVpa(null); }}
                  required
                />
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  style={{ whiteSpace: "nowrap", padding: "10px 12px" }}
                  onClick={handleValidateVpa}
                  disabled={!payeeVpa.trim() || loading}
                >
                  Verify VPA
                </button>
              </div>

              {payees.length > 0 && (
                <div className="reason-list">
                  {payees.map((p) => (
                    <button
                      type="button"
                      key={p.id}
                      className="reason-chip"
                      style={{ color: "#eef2ff", cursor: "pointer" }}
                      onClick={() => { setPayeeVpa(p.payee_vpa); setValidatedVpa(null); }}
                    >
                      {p.payee_vpa}
                    </button>
                  ))}
                </div>
              )}

              {validatedVpa && (
                <div className="alert alert-ok">
                  Verified: <strong>{validatedVpa.account_holder_name}</strong> ({validatedVpa.bank_code} · {validatedVpa.account_number_masked})
                  <br />
                  Account age: {validatedVpa.account_age_days} days
                  {validatedVpa.scam_reports_count > 0 && (
                    <span style={{ color: "#fca5a5", fontWeight: 700 }}>
                      {" "}· ⚠ {validatedVpa.scam_reports_count} scam report(s)
                    </span>
                  )}
                </div>
              )}

              <label>Amount (₹)</label>
              <input
                type="number"
                step="0.01"
                min="1"
                value={amountRupees}
                onChange={(e) => setAmountRupees(e.target.value)}
                required
              />

              <label>Note (optional)</label>
              <input
                placeholder="Dinner, rent, KYC..."
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />

              <div className="sim-box">
                <div className="muted" style={{ fontWeight: 600, color: "#c7d2fe" }}>
                  Risk Telemetry & Reversal Test Controls
                </div>
                <label className="checkbox-row">
                  <input type="checkbox" checked={onACall} onChange={(e) => setOnACall(e.target.checked)} />
                  <span>Simulated &ldquo;On a call&rdquo; session active</span>
                </label>
                <label className="checkbox-row">
                  <input type="checkbox" checked={useNewDevice} onChange={(e) => setUseNewDevice(e.target.checked)} />
                  <span>Use unrecognized / new device</span>
                </label>
                <label className="checkbox-row">
                  <input type="checkbox" checked={oddHour} onChange={(e) => setOddHour(e.target.checked)} />
                  <span>Simulate odd hour (02:00 AM IST)</span>
                </label>
                <label className="checkbox-row">
                  <input type="checkbox" checked={simCreditFail} onChange={(e) => setSimCreditFail(e.target.checked)} />
                  <span>Simulate payee credit failure (triggers auto-reversal)</span>
                </label>
              </div>

              <button className="btn btn-primary" disabled={loading}>
                {loading ? "Validating & Scoring..." : "Continue to Risk Check & Pay"}
              </button>
            </form>
          ) : (
            <div>
              <div className="space-between">
                <h3 style={{ margin: 0 }}>Payment Assessment</h3>
                <span className={`pill pill-${activePayment.risk_tier}`}>
                  {activePayment.risk_tier} ({activePayment.risk_score}/100)
                </span>
              </div>

              <div style={{ marginTop: 10 }}>
                <div className="muted">Paying</div>
                <div style={{ fontWeight: 700, fontSize: "1.05rem" }}>
                  {activePayment.payee_name} ({activePayment.payee_vpa})
                </div>
                <div style={{ fontSize: "1.35rem", fontWeight: 700, marginTop: 4 }}>
                  {formatRupees(activePayment.amount_paise)}
                </div>
                <div className="muted" style={{ marginTop: 4 }}>
                  Rules: {activePayment.rules_score} · XGBoost: {activePayment.ml_score} · Latency: {activePayment.risk_latency_ms} ms
                </div>
              </div>

              {activePayment.reason_codes?.length > 0 && (
                <div className="reason-list">
                  {activePayment.reason_codes.map((r) => (
                    <span className="reason-chip" key={r}>{r}</span>
                  ))}
                </div>
              )}

              {/* MEDIUM WARNING SCREEN */}
              {activePayment.status === "WARNING_PENDING" && (
                <div className="alert alert-warn">
                  <strong>Caution: Medium Scam Risk Detected</strong>
                  <p style={{ margin: "6px 0" }}>
                    Unusual patterns were detected on this transfer. Never share OTPs or transfer money under phone pressure.
                  </p>
                  <button className="btn btn-warning" onClick={handleAckWarning} disabled={loading}>
                    I Understand, Proceed to UPI PIN
                  </button>
                  <button className="btn btn-secondary" onClick={handleCancelPayment}>
                    Cancel Transfer
                  </button>
                </div>
              )}

              {/* HIGH COOLING-OFF SCREEN */}
              {activePayment.status === "COOLING_OFF" && (
                <div className="alert alert-high">
                  <strong>Cooling-Off Protection Hold</strong>
                  <p style={{ margin: "6px 0" }}>
                    High-risk indicators triggered a mandatory cooling-off delay before PIN entry.
                  </p>
                  <div className="countdown">
                    {coolingRemaining > 0 ? `${coolingRemaining}s remaining` : "Hold complete!"}
                  </div>
                  {coolingRemaining === 0 ? (
                    <form onSubmit={handleExecutePayment}>
                      <label>Enter UPI PIN to Complete</label>
                      <input
                        type="password"
                        value={upiPin}
                        onChange={(e) => setUpiPin(e.target.value)}
                        placeholder="4-6 digit PIN (demo: 1234)"
                        pattern="\d{4,6}"
                        required
                      />
                      <button className="btn btn-primary" disabled={loading}>
                        {loading ? "Settling..." : "Verify PIN & Pay"}
                      </button>
                    </form>
                  ) : null}
                  <button className="btn btn-secondary" onClick={handleCancelPayment}>
                    Cancel Transfer
                  </button>
                </div>
              )}

              {/* CRITICAL BLOCKED SCREEN */}
              {activePayment.status === "BLOCKED" && (
                <div className="alert alert-error">
                  <strong>Payment Blocked — Critical Scam Risk</strong>
                  <p style={{ margin: "6px 0" }}>
                    This transfer was blocked before reaching the NPCI switch to protect your funds. No money was debited.
                  </p>
                  <button className="btn btn-danger" onClick={() => handleReportScam(activePayment.id)}>
                    Report Payee as Scam
                  </button>
                  <button className="btn btn-secondary" onClick={resetPayFlow}>
                    Back to Pay
                  </button>
                </div>
              )}

              {/* LOW / ACKNOWLEDGED -> PIN ENTRY */}
              {activePayment.status === "AWAITING_PIN" && (
                <form onSubmit={handleExecutePayment} style={{ marginTop: 12 }}>
                  <label>Enter UPI PIN</label>
                  <input
                    type="password"
                    value={upiPin}
                    onChange={(e) => setUpiPin(e.target.value)}
                    placeholder="4-6 digit UPI PIN (demo: 1234)"
                    pattern="\d{4,6}"
                    required
                  />
                  <button className="btn btn-primary" disabled={loading}>
                    {loading ? "Processing via Switch..." : "Authorize & Pay"}
                  </button>
                  <button type="button" className="btn btn-secondary" onClick={handleCancelPayment}>
                    Cancel
                  </button>
                </form>
              )}

              {/* FINALIZED STATUS */}
              {["SUCCESS", "FAILED", "REVERSED", "CANCELLED"].includes(activePayment.status) && (
                <div
                  className={`alert ${
                    activePayment.status === "SUCCESS"
                      ? "alert-ok"
                      : activePayment.status === "REVERSED"
                      ? "alert-warn"
                      : "alert-error"
                  }`}
                >
                  <div className="space-between">
                    <strong>Status: {activePayment.status}</strong>
                    {activePayment.switch_rrn && <span>RRN: {activePayment.switch_rrn}</span>}
                  </div>
                  <p style={{ margin: "6px 0" }}>{activePayment.switch_message || "Completed"}</p>
                  <div className="row" style={{ marginTop: 8 }}>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => handleCheckStatus(activePayment.id)}
                    >
                      Refresh Switch Status
                    </button>
                    {activePayment.status === "SUCCESS" && (
                      <button
                        className="btn btn-danger btn-sm"
                        onClick={() => handleReportScam(activePayment.id)}
                      >
                        Report Scam
                      </button>
                    )}
                  </div>
                  <button className="btn btn-primary" onClick={resetPayFlow}>
                    Make Another Payment
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {tab === "payees" && (
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Add & Verify Payee by VPA</h3>
          <form onSubmit={handleAddPayee} className="row">
            <input
              placeholder="e.g. priya@banka or fresh.mart@bankb"
              value={newPayeeVpa}
              onChange={(e) => setNewPayeeVpa(e.target.value)}
              required
            />
            <button className="btn btn-primary btn-sm" style={{ padding: "10px 14px", whiteSpace: "nowrap" }} disabled={loading}>
              Add Payee
            </button>
          </form>

          <div style={{ marginTop: 14 }}>
            {payees.length === 0 ? (
              <div className="muted">No saved payees yet.</div>
            ) : (
              payees.map((p) => (
                <div className="list-item space-between" key={p.id}>
                  <div>
                    <div style={{ fontWeight: 600 }}>{p.payee_name}</div>
                    <div className="muted">
                      {p.payee_vpa} · {p.bank_code} · {p.account_age_days}d old
                      {p.scam_reports_count > 0 && ` · ⚠ ${p.scam_reports_count} reports`}
                    </div>
                  </div>
                  <div className="row">
                    <button
                      className="btn btn-primary btn-sm"
                      onClick={() => { setPayeeVpa(p.payee_vpa); setTab("pay"); resetPayFlow(); }}
                    >
                      Pay
                    </button>
                    <button className="btn btn-secondary btn-sm" onClick={() => handleDeletePayee(p.id)}>
                      ×
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {tab === "history" && (
        <div className="card">
          <div className="space-between">
            <h3 style={{ margin: 0 }}>Payment History</h3>
            <button className="btn btn-secondary btn-sm" onClick={() => refreshProfile()}>
              Refresh
            </button>
          </div>
          {history.length === 0 ? (
            <div className="muted" style={{ marginTop: 10 }}>No transactions yet.</div>
          ) : (
            history.map((tx) => (
              <div className="list-item" key={tx.id}>
                <div className="space-between">
                  <div>
                    <div style={{ fontWeight: 600 }}>{tx.payee_name}</div>
                    <div className="muted">{tx.payee_vpa}</div>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <div style={{ fontWeight: 700 }}>{formatRupees(tx.amount_paise)}</div>
                    <span className={`pill pill-${tx.status}`}>{tx.status}</span>
                  </div>
                </div>
                <div className="space-between" style={{ marginTop: 6 }}>
                  <span className="muted">
                    Risk: {tx.risk_score}/100 ({tx.risk_tier})
                    {tx.switch_rrn ? ` · RRN ${tx.switch_rrn}` : ""}
                  </span>
                  <div className="row">
                    <button className="btn btn-secondary btn-sm" onClick={() => handleCheckStatus(tx.id)}>
                      Status
                    </button>
                    {tx.status !== "BLOCKED" && (
                      <button className="btn btn-danger btn-sm" onClick={() => handleReportScam(tx.id)}>
                        Report
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}

