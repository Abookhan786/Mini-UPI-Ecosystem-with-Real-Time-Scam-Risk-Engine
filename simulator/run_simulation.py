"""10k+ Transfer Full-Flow Scam Simulator & Phase 1 (Rules) vs Phase 2 (XGBoost) Evaluator.

Generates synthetic normal users plus three scam archetypes:
  1. fake_bank_official_call
  2. fake_investment
  3. kyc_expiry

Exercises the full live UPI flow:
  Register -> VPA Validation (Switch) -> Real-time Risk Engine -> Warning Ack / Cooling-off / Block ->
  Execute Pay (Switch -> Bank A/B Debit & Credit) -> Status Check.
"""

import argparse
import asyncio
import json
import os
import random
import statistics
import time
import uuid
from dataclasses import dataclass
from typing import Dict, List, Tuple

import httpx

from shared.hmac_auth import sign_request_headers

PSP_URL = os.getenv("PSP_URL", "http://psp:8000")
BANK_A_URL = os.getenv("BANK_A_URL", "http://bank-a:8000")
BANK_B_URL = os.getenv("BANK_B_URL", "http://bank-b:8000")
HMAC_SECRET_PSP_BANK = os.getenv("HMAC_SECRET_PSP_BANK", "hmac-psp-bank-secret-7a8b9c0d1e2f")

ANALYST_USERNAME = os.getenv("ANALYST_USERNAME", "analyst")
ANALYST_PASSWORD = os.getenv("ANALYST_PASSWORD", "Analyst@123")


@dataclass
class SimUser:
    username: str
    vpa: str
    bank_code: str
    upi_pin: str
    device_id: str
    token: str
    avg_amount_paise: int


@dataclass
class SimPayee:
    vpa: str
    bank_code: str
    is_scam_mule: bool
    scam_type: str | None = None


def compute_binary_metrics(y_true: List[int], scores: List[int], threshold: int = 30) -> Dict[str, float]:
    tp = fp = tn = fn = 0
    for yt, sc in zip(y_true, scores):
        yp = 1 if sc >= threshold else 0
        if yt == 1 and yp == 1:
            tp += 1
        elif yt == 0 and yp == 1:
            fp += 1
        elif yt == 0 and yp == 0:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    friction_share = (tp + fp) / len(y_true) if y_true else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    # Breakdown of high+critical holds/blocks (score >= 55)
    hold_or_block = sum(1 for sc in scores if sc >= 55)
    blocked = sum(1 for sc in scores if sc >= 80)

    return {
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "friction_share": round(friction_share, 4),
        "hold_or_block_share": round(hold_or_block / len(y_true), 4) if y_true else 0.0,
        "block_share": round(blocked / len(y_true), 4) if y_true else 0.0,
    }


async def provision_bank_payee(
    client: httpx.AsyncClient,
    vpa: str,
    name: str,
    bank_code: str,
    age_days: int,
):
    bank_url = BANK_A_URL if bank_code == "BANKA" else BANK_B_URL
    path = "/accounts/provision"
    payload = {
        "vpa": vpa,
        "account_holder_name": name,
        "upi_pin": "1234",
        "initial_balance_paise": 5000000,
        "account_age_days": age_days,
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_BANK, "POST", path, body)
    headers["Content-Type"] = "application/json"
    resp = await client.post(f"{bank_url}{path}", content=body, headers=headers)
    if resp.status_code not in (200, 201, 409):
        resp.raise_for_status()


async def register_sim_user(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    idx: int,
    run_tag: str,
) -> SimUser:
    bank_code = "BANKA" if idx % 2 == 0 else "BANKB"
    suffix = "banka" if bank_code == "BANKA" else "bankb"
    uname = f"simu_{run_tag}_{idx}"
    device_id = f"sim-dev-{idx}"
    pin = "4321"
    async with sem:
        resp = await client.post(
            f"{PSP_URL}/api/auth/register",
            json={
                "username": uname,
                "email": f"{uname}@sim.local",
                "full_name": f"Sim User {idx}",
                "phone": f"+9198000{idx:05d}",
                "password": "SimUser@123",
                "bank_code": bank_code,
                "upi_pin": pin,
                "device_id": device_id,
                "initial_balance_paise": 90000000,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        return SimUser(
            username=uname,
            vpa=f"{uname}@{suffix}",
            bank_code=bank_code,
            upi_pin=pin,
            device_id=device_id,
            token=data["access_token"],
            avg_amount_paise=data["user"]["avg_tx_amount_paise"],
        )


async def wait_for_services(client: httpx.AsyncClient):
    for name, url in [("PSP", PSP_URL), ("BankA", BANK_A_URL), ("BankB", BANK_B_URL)]:
        for _ in range(40):
            try:
                r = await client.get(f"{url}/health")
                if r.status_code == 200:
                    break
            except Exception:
                pass
            await asyncio.sleep(1.0)
        else:
            raise RuntimeError(f"{name} did not become healthy in time at {url}")


async def run_simulation(total_transfers: int = 10500, concurrency: int = 32, scam_rate: float = 0.18):
    run_tag = uuid.uuid4().hex[:6]
    rng = random.Random(42)
    limits = httpx.Limits(
        max_connections=concurrency * 3,
        max_keepalive_connections=concurrency,
        keepalive_expiry=2.5,
    )

    async with httpx.AsyncClient(timeout=120.0, limits=limits) as client:
        await wait_for_services(client)

        # Login as analyst to seed scam payee reputations & save simulation metrics
        analyst_resp = await client.post(
            f"{PSP_URL}/api/auth/login",
            json={"username": ANALYST_USERNAME, "password": ANALYST_PASSWORD},
        )
        analyst_resp.raise_for_status()
        analyst_token = analyst_resp.json()["access_token"]

        # 1. Provision legitimate merchant/peer payees & scam mule payees on Bank A / B
        print(f"[{run_tag}] Provisioning synthetic merchant & scam mule payees...")
        legit_payees: List[SimPayee] = [
            SimPayee("chai.corner@banka", "BANKA", False),
            SimPayee("fresh.mart@bankb", "BANKB", False),
        ]
        for m in range(18):
            bcode = "BANKA" if m % 2 == 0 else "BANKB"
            suf = "banka" if bcode == "BANKA" else "bankb"
            vpa = f"merchant_{run_tag}_{m}@{suf}"
            await provision_bank_payee(client, vpa, f"Merchant Store {m}", bcode, age_days=rng.randint(90, 800))
            legit_payees.append(SimPayee(vpa, bcode, False))

        scam_payees: Dict[str, List[SimPayee]] = {
            "fake_bank_official_call": [SimPayee("scam.officer@bankb", "BANKB", True, "fake_bank_official_call")],
            "fake_investment": [SimPayee("scam.invest@bankb", "BANKB", True, "fake_investment")],
            "kyc_expiry": [SimPayee("scam.kyc@banka", "BANKA", True, "kyc_expiry")],
        }
        # Create additional fresh/young mule accounts (1-10 days old)
        for stype in scam_payees:
            for k in range(4):
                bcode = "BANKA" if (k % 2 == 0) else "BANKB"
                suf = "banka" if bcode == "BANKA" else "bankb"
                vpa = f"mule_{stype[:4]}_{run_tag}_{k}@{suf}"
                await provision_bank_payee(
                    client, vpa, f"Mule Account {k}", bcode, age_days=rng.randint(1, 8)
                )
                scam_payees[stype].append(SimPayee(vpa, bcode, True, stype))

        # 2. Register synthetic normal users (~1 user per 3 normal txns so velocity stays realistic!)
        num_scam = int(total_transfers * scam_rate)
        num_normal = total_transfers - num_scam
        num_users = max(400, min(2200, (num_normal // 4) + 50))
        print(f"[{run_tag}] Registering {num_users} synthetic users across Bank A & Bank B...")
        reg_sem = asyncio.Semaphore(10)
        t_reg = time.perf_counter()
        sim_users: List[SimUser] = await asyncio.gather(
            *[register_sim_user(client, reg_sem, i, run_tag) for i in range(num_users)]
        )
        print(f"[{run_tag}] Registered {len(sim_users)} users in {time.perf_counter() - t_reg:.1f}s")

        # Pre-seed 1st payment for ~70% of users to establish known payee behavior, OR include in transfer plan
        # Build transfer plan
        plan: List[Tuple[int, str, SimUser, SimPayee]] = []
        scam_types = ["fake_bank_official_call", "fake_investment", "kyc_expiry"]
        for i in range(total_transfers):
            user = sim_users[i % num_users]
            if i < num_scam:
                stype = scam_types[i % 3]
                payee = rng.choice(scam_payees[stype])
                plan.append((1, stype, user, payee))
            else:
                payee = rng.choice(legit_payees)
                plan.append((0, "normal", user, payee))
        rng.shuffle(plan)

        # 3. Execute all transfers through the full live UPI flow
        print(f"[{run_tag}] Running {total_transfers} transfers through full live flow (concurrency={concurrency})...")
        t_start = time.perf_counter()
        tx_sem = asyncio.Semaphore(concurrency)

        y_true: List[int] = []
        rules_scores: List[int] = []
        ml_scores: List[int] = []
        hybrid_scores: List[int] = []
        latencies: List[float] = []
        tx_labels: List[str] = []
        status_counts: Dict[str, int] = {}

        completed = 0
        async def execute_one(idx: int, label: int, stype: str, user: SimUser, payee: SimPayee):
            nonlocal completed
            if label == 0:
                # Normal transfer parameters
                amount_paise = int(user.avg_amount_paise * rng.uniform(0.3, 2.2))
                on_a_call = rng.random() < 0.02
                device_id = user.device_id if rng.random() < 0.97 else f"alt-dev-{idx}"
                tx_hour = rng.choice([9, 10, 11, 13, 15, 17, 19, 21, 2]) if rng.random() < 0.12 else rng.randint(8, 22)
            elif stype == "fake_bank_official_call":
                amount_paise = int(user.avg_amount_paise * rng.uniform(5.0, 22.0))
                on_a_call = rng.random() < 0.92
                device_id = user.device_id if rng.random() < 0.75 else f"remote-dev-{idx}"
                tx_hour = rng.choice([1, 2, 3, 11, 16, 22])
            elif stype == "fake_investment":
                amount_paise = int(user.avg_amount_paise * rng.uniform(7.0, 30.0))
                on_a_call = rng.random() < 0.40
                device_id = user.device_id
                tx_hour = rng.choice([0, 1, 14, 19, 23])
            else:  # kyc_expiry
                amount_paise = int(user.avg_amount_paise * rng.uniform(3.5, 16.0))
                on_a_call = rng.random() < 0.55
                device_id = f"phish-dev-{idx}" if rng.random() < 0.75 else user.device_id
                tx_hour = rng.choice([1, 2, 3, 4, 10, 18])

            idem_key = f"sim-{run_tag}-{idx}"
            headers = {"Authorization": f"Bearer {user.token}", "Idempotency-Key": idem_key}

            async with tx_sem:
                for attempt in range(3):
                    try:
                        # Step A: Initiate payment (validates VPA via switch + runs real-time risk engine)
                        init_resp = await client.post(
                            f"{PSP_URL}/api/payments/initiate",
                            headers=headers,
                            json={
                                "payee_vpa": payee.vpa,
                                "amount_paise": max(100, amount_paise),
                                "note": f"sim:{stype}",
                                "device_id": device_id,
                                "on_a_call": on_a_call,
                                "tx_hour": tx_hour,
                                "idempotency_key": idem_key,
                            },
                        )
                        init_resp.raise_for_status()
                        p = init_resp.json()

                        # Step B: Follow flow based on risk tier
                        if p["status"] == "WARNING_PENDING":
                            ack = await client.post(
                                f"{PSP_URL}/api/payments/{p['id']}/acknowledge-warning",
                                headers={"Authorization": f"Bearer {user.token}"},
                            )
                            ack.raise_for_status()
                            p = ack.json()

                        if p["status"] == "AWAITING_PIN":
                            ex = await client.post(
                                f"{PSP_URL}/api/payments/{p['id']}/execute",
                                headers={"Authorization": f"Bearer {user.token}"},
                                json={"upi_pin": user.upi_pin},
                            )
                            ex.raise_for_status()
                            p = ex.json()

                        # Step C: Verify status endpoint on sampled txns
                        if idx % 20 == 0:
                            st = await client.get(
                                f"{PSP_URL}/api/payments/{p['id']}/status",
                                headers={"Authorization": f"Bearer {user.token}"},
                            )
                            st.raise_for_status()
                        break
                    except httpx.TransportError:
                        if attempt == 2:
                            raise
                        await asyncio.sleep(0.1 * (attempt + 1))

            completed += 1
            if completed % 2000 == 0:
                print(f"[{run_tag}] Progress: {completed}/{total_transfers} transfers ({time.perf_counter() - t_start:.1f}s)", flush=True)
            return label, stype, p["rules_score"], p["ml_score"], p["risk_score"], p["risk_latency_ms"], p["status"]

        results = await asyncio.gather(
            *[execute_one(i, lbl, st, u, py) for i, (lbl, st, u, py) in enumerate(plan)]
        )

        elapsed = time.perf_counter() - t_start
        for label, stype, r_sc, m_sc, h_sc, lat, st in results:
            y_true.append(label)
            tx_labels.append(stype)
            rules_scores.append(r_sc)
            ml_scores.append(m_sc)
            hybrid_scores.append(h_sc)
            latencies.append(lat)
            status_counts[st] = status_counts.get(st, 0) + 1

        rules_metrics = compute_binary_metrics(y_true, rules_scores, threshold=30)
        xgb_metrics = compute_binary_metrics(y_true, ml_scores, threshold=30)
        hybrid_metrics = compute_binary_metrics(y_true, hybrid_scores, threshold=30)

        # Per-scam-type recall breakdown
        scam_breakdown = {}
        for stype in scam_types:
            idxs = [i for i, lbl in enumerate(tx_labels) if lbl == stype]
            cnt = len(idxs)
            rules_rec = sum(1 for i in idxs if rules_scores[i] >= 30) / cnt if cnt else 0.0
            xgb_rec = sum(1 for i in idxs if ml_scores[i] >= 30) / cnt if cnt else 0.0
            hyb_rec = sum(1 for i in idxs if hybrid_scores[i] >= 30) / cnt if cnt else 0.0
            scam_breakdown[stype] = {
                "count": cnt,
                "rules_recall": round(rules_rec, 4),
                "xgboost_recall": round(xgb_rec, 4),
                "hybrid_recall": round(hyb_rec, 4),
            }

        sorted_lat = sorted(latencies)
        avg_lat = round(statistics.mean(sorted_lat), 3)
        p99_lat = round(sorted_lat[int(0.99 * len(sorted_lat))], 3)

        # Persist simulation report to PSP for Analyst Dashboard
        save_resp = await client.post(
            f"{PSP_URL}/api/analyst/simulations",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "total_transfers": total_transfers,
                "scam_transfers": num_scam,
                "normal_transfers": num_normal,
                "rules_metrics": rules_metrics,
                "xgboost_metrics": xgb_metrics,
                "scam_breakdown": scam_breakdown,
                "avg_latency_ms": avg_lat,
                "p99_latency_ms": p99_lat,
            },
        )
        save_resp.raise_for_status()

        report = {
            "run_tag": run_tag,
            "total_transfers": total_transfers,
            "normal_transfers": num_normal,
            "scam_transfers": num_scam,
            "wall_time_seconds": round(elapsed, 2),
            "throughput_tps": round(total_transfers / elapsed, 1),
            "risk_latency_ms": {"avg": avg_lat, "p99": p99_lat, "max": round(max(sorted_lat), 3)},
            "status_distribution": status_counts,
            "phase_1_weighted_rules": rules_metrics,
            "phase_2_xgboost": xgb_metrics,
            "hybrid_blended": hybrid_metrics,
            "scam_type_breakdown": scam_breakdown,
        }
        print("\n=== MINI UPI SCAM SIMULATOR REPORT ===")
        print(json.dumps(report, indent=2))
        return report


def main():
    parser = argparse.ArgumentParser(description="Run 10k+ UPI full-flow scam simulation")
    parser.add_argument("--count", type=int, default=10500, help="Total transfers to execute")
    parser.add_argument("--concurrency", type=int, default=32, help="Concurrent transfer workers")
    parser.add_argument("--scam-rate", type=float, default=0.18, help="Fraction of scam transfers")
    args = parser.parse_args()
    asyncio.run(run_simulation(total_transfers=args.count, concurrency=args.concurrency, scam_rate=args.scam_rate))


if __name__ == "__main__":
    main()

