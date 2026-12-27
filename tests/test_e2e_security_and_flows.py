"""End-to-end integration & security verification suite for the running Docker Compose stack."""

import json
import os
import time
import uuid

import httpx

from shared.hmac_auth import sign_request_headers

PSP_URL = os.getenv("PSP_URL", "http://localhost:8000")
SWITCH_URL = os.getenv("SWITCH_URL", "http://localhost:8003")
HMAC_SECRET_PSP_SWITCH = os.getenv(
    "HMAC_SECRET_PSP_SWITCH", "hmac-psp-switch-secret-9f8e7d6c5b4a"
)


def login(client: httpx.Client, username: str, password: str) -> dict:
    r = client.post(f"{PSP_URL}/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def test_hmac_tamper_and_replay_rejected(client: httpx.Client):
    path = "/validate-address"
    body = json.dumps({"vpa": "neha@bankb"}).encode("utf-8")
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_SWITCH, "POST", path, body)
    headers["Content-Type"] = "application/json"

    # 1. Valid signed call succeeds
    r1 = client.post(f"{SWITCH_URL}{path}", content=body, headers=headers)
    assert r1.status_code == 200, r1.text
    assert r1.json()["valid"] is True

    # 2. Replay of exact same signed request (same nonce) is rejected
    r2 = client.post(f"{SWITCH_URL}{path}", content=body, headers=headers)
    assert r2.status_code == 401, f"Expected replay rejection, got {r2.status_code}"

    # 3. Tampered body with fresh headers signed for original body is rejected
    fresh_headers = sign_request_headers("psp", HMAC_SECRET_PSP_SWITCH, "POST", path, body)
    fresh_headers["Content-Type"] = "application/json"
    tampered_body = json.dumps({"vpa": "arjun@banka"}).encode("utf-8")
    r3 = client.post(f"{SWITCH_URL}{path}", content=tampered_body, headers=fresh_headers)
    assert r3.status_code == 401, f"Expected tamper rejection, got {r3.status_code}"

    # 4. Stale timestamp is rejected
    old_ts = str(int(time.time()) - 300)
    stale_headers = sign_request_headers(
        "psp", HMAC_SECRET_PSP_SWITCH, "POST", path, body, timestamp=old_ts
    )
    stale_headers["Content-Type"] = "application/json"
    r4 = client.post(f"{SWITCH_URL}{path}", content=body, headers=stale_headers)
    assert r4.status_code == 401, f"Expected stale timestamp rejection, got {r4.status_code}"
    print("[PASS] HMAC tamper, replay, and stale timestamp rejection verified")


def test_low_risk_and_idempotency_and_status(client: httpx.Client):
    arjun = login(client, "arjun", "Pass@1234")
    tok = arjun["access_token"]
    h = {"Authorization": f"Bearer {tok}"}

    bal_before = client.get(f"{PSP_URL}/api/auth/me", headers=h).json()["balance_paise"]
    idem = f"test-idem-{uuid.uuid4().hex}"

    # Initiate low-risk payment to known payee chai.corner@banka
    r_init = client.post(
        f"{PSP_URL}/api/payments/initiate",
        headers={**h, "Idempotency-Key": idem},
        json={
            "payee_vpa": "chai.corner@banka",
            "amount_paise": 10000,
            "device_id": "dev-arjun-1",
            "on_a_call": False,
            "tx_hour": 14,
            "idempotency_key": idem,
        },
    )
    assert r_init.status_code == 200, r_init.text
    p = r_init.json()
    assert p["risk_tier"] == "LOW", p
    assert p["risk_latency_ms"] < 100.0, f"Risk latency exceeded 100ms: {p['risk_latency_ms']}"
    assert p["status"] == "AWAITING_PIN"

    # Idempotency retry on initiate returns exact same payment ID
    r_init_2 = client.post(
        f"{PSP_URL}/api/payments/initiate",
        headers={**h, "Idempotency-Key": idem},
        json={
            "payee_vpa": "chai.corner@banka",
            "amount_paise": 10000,
            "device_id": "dev-arjun-1",
            "on_a_call": False,
            "tx_hour": 14,
            "idempotency_key": idem,
        },
    )
    assert r_init_2.json()["id"] == p["id"]

    # Execute payment
    r_exec1 = client.post(
        f"{PSP_URL}/api/payments/{p['id']}/execute",
        headers=h,
        json={"upi_pin": "1234"},
    )
    assert r_exec1.status_code == 200, r_exec1.text
    assert r_exec1.json()["status"] == "SUCCESS"

    # Retry execute (must NOT double-debit!)
    r_exec2 = client.post(
        f"{PSP_URL}/api/payments/{p['id']}/execute",
        headers=h,
        json={"upi_pin": "1234"},
    )
    assert r_exec2.status_code == 200
    assert r_exec2.json()["status"] == "SUCCESS"

    bal_after = client.get(f"{PSP_URL}/api/auth/me", headers=h).json()["balance_paise"]
    assert bal_before - bal_after == 10000, f"Expected single 10000 debit, got {bal_before - bal_after}"

    # Status endpoint check
    r_st = client.get(f"{PSP_URL}/api/payments/{p['id']}/status", headers=h)
    assert r_st.status_code == 200
    assert r_st.json()["status"] == "SUCCESS"
    assert r_st.json()["switch_rrn"] is not None
    print("[PASS] Low-risk flow, <100ms scoring, idempotency (no double-debit), and status verified")


def test_reversal_on_credit_failure(client: httpx.Client):
    arjun = login(client, "arjun", "Pass@1234")
    tok = arjun["access_token"]
    h = {"Authorization": f"Bearer {tok}"}

    bal_before = client.get(f"{PSP_URL}/api/auth/me", headers=h).json()["balance_paise"]
    idem = f"test-rev-{uuid.uuid4().hex}"
    r_init = client.post(
        f"{PSP_URL}/api/payments/initiate",
        headers=h,
        json={
            "payee_vpa": "chai.corner@banka",
            "amount_paise": 20000,
            "device_id": "dev-arjun-1",
            "on_a_call": False,
            "tx_hour": 15,
            "idempotency_key": idem,
        },
    )
    assert r_init.status_code == 200
    p = r_init.json()

    r_exec = client.post(
        f"{PSP_URL}/api/payments/{p['id']}/execute",
        headers=h,
        json={"upi_pin": "1234", "simulate_credit_failure": True},
    )
    assert r_exec.status_code == 200, r_exec.text
    res = r_exec.json()
    assert res["status"] == "REVERSED", res
    assert res["reversed"] is True

    bal_after = client.get(f"{PSP_URL}/api/auth/me", headers=h).json()["balance_paise"]
    assert bal_after == bal_before, f"Expected refunded balance {bal_before}, got {bal_after}"
    print("[PASS] Switch debit reversal on credit failure verified (balance preserved)")


def test_tiers_and_ownership_and_analyst(client: httpx.Client):
    arjun = login(client, "arjun", "Pass@1234")
    neha = login(client, "neha", "Pass@1234")
    analyst = login(client, "analyst", "Analyst@123")

    h_arjun = {"Authorization": f"Bearer {arjun['access_token']}"}
    h_neha = {"Authorization": f"Bearer {neha['access_token']}"}
    h_analyst = {"Authorization": f"Bearer {analyst['access_token']}"}

    # Critical risk payment -> BLOCKED
    r_crit = client.post(
        f"{PSP_URL}/api/payments/initiate",
        headers=h_arjun,
        json={
            "payee_vpa": "scam.officer@bankb",
            "amount_paise": 2500000,
            "device_id": "unknown-dev-99",
            "on_a_call": True,
            "tx_hour": 2,
            "idempotency_key": f"crit-{uuid.uuid4().hex}",
        },
    )
    assert r_crit.status_code == 200, r_crit.text
    crit = r_crit.json()
    assert crit["risk_tier"] == "CRITICAL", crit
    assert crit["status"] == "BLOCKED"
    assert len(crit["reason_codes"]) >= 3

    # Attempting to execute a BLOCKED payment fails with 403
    r_blk_exec = client.post(
        f"{PSP_URL}/api/payments/{crit['id']}/execute",
        headers=h_arjun,
        json={"upi_pin": "1234"},
    )
    assert r_blk_exec.status_code == 403

    # Ownership check: Neha cannot read Arjun's payment
    r_own = client.get(f"{PSP_URL}/api/payments/{crit['id']}/status", headers=h_neha)
    assert r_own.status_code == 403

    # Role check: Arjun cannot access analyst endpoints
    r_role = client.get(f"{PSP_URL}/api/analyst/flagged", headers=h_arjun)
    assert r_role.status_code == 403

    # Medium risk -> WARNING_PENDING -> Acknowledge -> AWAITING_PIN
    r_med = client.post(
        f"{PSP_URL}/api/payments/initiate",
        headers=h_arjun,
        json={
            "payee_vpa": "priya@banka",
            "amount_paise": 180000,
            "device_id": "dev-arjun-1",
            "on_a_call": False,
            "tx_hour": 2,
            "risk_mode": "rules",
            "idempotency_key": f"med-{uuid.uuid4().hex}",
        },
    )
    assert r_med.status_code == 200
    med = r_med.json()
    assert med["risk_tier"] == "MEDIUM", med
    assert med["status"] == "WARNING_PENDING"

    # Analyst reviews critical payment and checks audit logs
    r_dec = client.post(
        f"{PSP_URL}/api/analyst/payments/{crit['id']}/decision",
        headers=h_analyst,
        json={"decision": "CONFIRMED_SCAM", "notes": "Confirmed bank impersonation scam"},
    )
    assert r_dec.status_code == 200
    assert r_dec.json()["analyst_status"] == "CONFIRMED_SCAM"

    r_logs = client.get(f"{PSP_URL}/api/analyst/audit-logs?limit=20", headers=h_analyst)
    assert r_logs.status_code == 200
    assert any(l["payment_id"] == crit["id"] for l in r_logs.json())
    print("[PASS] Risk tiers, ownership checks, RBAC, analyst decisions, and audit logs verified")


def main():
    with httpx.Client(timeout=15.0) as client:
        test_hmac_tamper_and_replay_rejected(client)
        test_low_risk_and_idempotency_and_status(client)
        test_reversal_on_credit_failure(client)
        test_tiers_and_ownership_and_analyst(client)
    print("\nALL E2E SECURITY & FLOW TESTS PASSED!")


if __name__ == "__main__":
    main()

