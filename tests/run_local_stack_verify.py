"""Local live multi-service runner: launches Bank A, Bank B, Switch, PSP, runs E2E security tests + 10k+ simulator."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests.test_e2e_security_and_flows import (  # noqa: E402
    test_hmac_tamper_and_replay_rejected,
    test_low_risk_and_idempotency_and_status,
    test_reversal_on_credit_failure,
    test_tiers_and_ownership_and_analyst,
)


def wait_health(url: str, name: str):
    for _ in range(60):
        try:
            r = httpx.get(f"{url}/health", timeout=2.0)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{name} failed to start at {url}")


def test_rate_limiting(psp_url: str):
    with httpx.Client(timeout=10.0) as client:
        hit_429 = False
        for _ in range(35):
            r = client.post(
                f"{psp_url}/api/auth/login",
                json={"username": "arjun", "password": "wrong-password"},
            )
            if r.status_code == 429:
                hit_429 = True
                break
        assert hit_429, "Expected 429 Too Many Requests after >30 rapid login attempts"
        print("[PASS] Rate limiting (429) on login endpoint verified")


def test_cooling_off_hold_and_expiry(psp_url: str):
    with httpx.Client(timeout=10.0) as client:
        login_r = client.post(
            f"{psp_url}/api/auth/login",
            json={"username": "priya", "password": "Pass@1234"},
        )
        assert login_r.status_code == 200, login_r.text
        tok = login_r.json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # Trigger HIGH risk (rules_score ~68: on_a_call=True(+28) + new_payee(+12) + young payee scam.kyc@banka(4d,+18) + high_amt or reports)
        # Use rules mode with carefully chosen signals so tier == HIGH (55..79)
        r_init = client.post(
            f"{psp_url}/api/payments/initiate",
            headers=h,
            json={
                "payee_vpa": "rohan@banka",
                "amount_paise": 250000,  # ~3.1x priya's 80k norm -> +12
                "device_id": "new-untrusted-dev",  # +14
                "on_a_call": True,  # +28
                "tx_hour": 14,
                "risk_mode": "rules",
                # new_payee(+12) + on_a_call(+28) + new_device(+14) + elevated_amt(+12) + synergy(+10) = 76 -> HIGH!
            },
        )
        assert r_init.status_code == 200, r_init.text
        p = r_init.json()
        assert p["risk_tier"] == "HIGH", p
        assert p["status"] == "COOLING_OFF", p

        # Immediate execute must be rejected with 425 Too Early
        r_early = client.post(
            f"{psp_url}/api/payments/{p['id']}/execute",
            headers=h,
            json={"upi_pin": "2345"},
        )
        assert r_early.status_code == 425, f"Expected 425 during cooling-off, got {r_early.status_code}"

        # Wait for short test cooling-off (3s in local verify env)
        time.sleep(3.5)
        r_ok = client.post(
            f"{psp_url}/api/payments/{p['id']}/execute",
            headers=h,
            json={"upi_pin": "2345"},
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["status"] == "SUCCESS"
        print("[PASS] HIGH-risk cooling-off hold (425) and post-delay settlement verified")


def main():
    py = sys.executable
    tmpdir = Path(tempfile.mkdtemp(prefix="mini_upi_"))
    procs = []
    try:
        base_env = os.environ.copy()
        base_env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{ROOT / 'services' / 'bank'}"
        base_env["REDIS_URL"] = ""
        base_env["HMAC_MAX_SKEW_SECONDS"] = "60"

        # 1. Start Bank A (18001)
        env_a = base_env.copy()
        env_a.update({
            "BANK_CODE": "BANKA",
            "BANK_VPA_SUFFIX": "banka",
            "BANK_IFSC": "BNKA0000001",
            "DATABASE_URL": f"sqlite:///{tmpdir / 'bank_a.db'}",
            "PYTHONPATH": f"{ROOT}{os.pathsep}{ROOT / 'services' / 'bank'}",
        })
        procs.append(subprocess.Popen(
            [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18001", "--log-level", "warning"],
            env=env_a, cwd=str(ROOT / "services" / "bank"),
        ))

        # 2. Start Bank B (18002)
        env_b = base_env.copy()
        env_b.update({
            "BANK_CODE": "BANKB",
            "BANK_VPA_SUFFIX": "bankb",
            "BANK_IFSC": "BNKB0000002",
            "DATABASE_URL": f"sqlite:///{tmpdir / 'bank_b.db'}",
            "PYTHONPATH": f"{ROOT}{os.pathsep}{ROOT / 'services' / 'bank'}",
        })
        procs.append(subprocess.Popen(
            [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18002", "--log-level", "warning"],
            env=env_b, cwd=str(ROOT / "services" / "bank"),
        ))

        wait_health("http://127.0.0.1:18001", "Bank A")
        wait_health("http://127.0.0.1:18002", "Bank B")

        # 3. Start Switch (18003)
        env_sw = base_env.copy()
        env_sw.update({
            "DATABASE_URL": f"sqlite:///{tmpdir / 'switch.db'}",
            "BANK_A_URL": "http://127.0.0.1:18001",
            "BANK_B_URL": "http://127.0.0.1:18002",
            "PYTHONPATH": f"{ROOT}{os.pathsep}{ROOT / 'services' / 'switch'}",
        })
        procs.append(subprocess.Popen(
            [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18003", "--log-level", "warning"],
            env=env_sw, cwd=str(ROOT / "services" / "switch"),
        ))
        wait_health("http://127.0.0.1:18003", "Switch")

        # 4. Start PSP (18000)
        env_psp = base_env.copy()
        env_psp.update({
            "DATABASE_URL": f"sqlite:///{tmpdir / 'psp.db'}",
            "SWITCH_URL": "http://127.0.0.1:18003",
            "BANK_A_URL": "http://127.0.0.1:18001",
            "BANK_B_URL": "http://127.0.0.1:18002",
            "COOLING_OFF_SECONDS": "3",
            "REGISTER_RATE_LIMIT_PER_MIN": "10000",
            "PAY_RATE_LIMIT_PER_MIN": "5000",
            "LOGIN_RATE_LIMIT_PER_MIN": "30",
            "PYTHONPATH": f"{ROOT}{os.pathsep}{ROOT / 'services' / 'psp'}",
        })
        procs.append(subprocess.Popen(
            [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18000", "--log-level", "warning"],
            env=env_psp, cwd=str(ROOT / "services" / "psp"),
        ))
        wait_health("http://127.0.0.1:18000", "PSP")

        print("All 4 local FastAPI services healthy! Running security & E2E tests...")
        os.environ["PSP_URL"] = "http://127.0.0.1:18000"
        os.environ["SWITCH_URL"] = "http://127.0.0.1:18003"
        # Update module-level URLs in imported test module
        import tests.test_e2e_security_and_flows as e2e
        e2e.PSP_URL = "http://127.0.0.1:18000"
        e2e.SWITCH_URL = "http://127.0.0.1:18003"

        with httpx.Client(timeout=15.0) as client:
            test_hmac_tamper_and_replay_rejected(client)
            test_low_risk_and_idempotency_and_status(client)
            test_reversal_on_credit_failure(client)
            test_tiers_and_ownership_and_analyst(client)

        test_cooling_off_hold_and_expiry("http://127.0.0.1:18000")

        print("\nRunning 10,500-transfer full-flow scam simulator...")
        sim_env = base_env.copy()
        sim_env.update({
            "PSP_URL": "http://127.0.0.1:18000",
            "BANK_A_URL": "http://127.0.0.1:18001",
            "BANK_B_URL": "http://127.0.0.1:18002",
            "PYTHONPATH": str(ROOT),
        })
        sim_proc = subprocess.run(
            [py, "-u", str(ROOT / "simulator" / "run_simulation.py"), "--count", "10500", "--concurrency", "20"],
            env=sim_env,
            check=True,
        )
        assert sim_proc.returncode == 0

        # Run rate-limit exhaustion test last so it doesn't block simulator's analyst login on 127.0.0.1
        test_rate_limiting("http://127.0.0.1:18000")
        print("\nALL LOCAL STACK E2E TESTS + 10.5K SIMULATOR PASSED!")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

