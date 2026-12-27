"""Phase 2: XGBoost real-time scam classifier + synthetic trainer + fast inference."""

import math
import os
from pathlib import Path
from typing import List, Tuple

import numpy as np
import xgboost as xgb

from app.risk.features import FEATURE_NAMES, RiskSignals
from app.risk.rules import evaluate_rules, score_to_tier

MODEL_PATH = Path(__file__).resolve().parent / "xgb_scam_model.json"

_booster: xgb.Booster | None = None


def generate_synthetic_training_data(
    n_samples: int = 12000, seed: int = 42
) -> Tuple[np.ndarray, np.ndarray]:
    """Generate labeled normal + 3 scam archetypes (bank call, fake investment, KYC expiry)."""
    rng = np.random.default_rng(seed)
    X_list = []
    y_list = []

    n_normal = int(n_samples * 0.78)
    n_scam = n_samples - n_normal

    # Normal transfers (with occasional benign anomalies like new payee, high amount, or odd hour)
    for _ in range(n_normal):
        is_new_payee = int(rng.random() < 0.22)
        baseline = rng.uniform(25000, 300000)
        amount_ratio = float(np.clip(rng.lognormal(mean=0.0, sigma=0.65), 0.1, 12.0))
        amount_paise = baseline * amount_ratio
        log_amt = math.log1p(amount_paise)
        payee_age = int(rng.integers(35, 900)) if rng.random() < 0.92 else int(rng.integers(5, 35))
        scam_reports = 0 if rng.random() < 0.985 else 1
        vel_cnt = int(rng.choice([0, 0, 0, 1, 1, 2, 3, 4], p=[0.45, 0.2, 0.1, 0.1, 0.06, 0.05, 0.03, 0.01]))
        vel_amt_ratio = amount_ratio * (1 + vel_cnt * 0.6)
        is_new_device = int(rng.random() < 0.04)
        is_odd_hour = int(rng.random() < 0.08)
        on_a_call = int(rng.random() < 0.03)
        X_list.append([
            is_new_payee, amount_ratio, log_amt, payee_age, scam_reports,
            vel_cnt, vel_amt_ratio, is_new_device, is_odd_hour, on_a_call,
        ])
        y_list.append(0)

    # 3 Scam archetypes
    scam_types = ["bank_call", "fake_investment", "kyc_expiry"]
    for i in range(n_scam):
        stype = scam_types[i % 3]
        baseline = rng.uniform(30000, 150000)

        if stype == "bank_call":
            # Fake bank-official call: on_a_call high, new payee, high amount, often young/reported payee
            is_new_payee = int(rng.random() < 0.94)
            amount_ratio = float(rng.uniform(4.5, 30.0))
            payee_age = int(rng.integers(1, 25))
            scam_reports = int(rng.choice([0, 1, 2, 4, 7], p=[0.2, 0.25, 0.25, 0.2, 0.1]))
            vel_cnt = int(rng.integers(1, 5))
            is_new_device = int(rng.random() < 0.25)
            is_odd_hour = int(rng.random() < 0.25)
            on_a_call = int(rng.random() < 0.90)
        elif stype == "fake_investment":
            # Fake investment: escalating velocity, high amount vs norm, new/young payee with reports
            is_new_payee = int(rng.random() < 0.85)
            amount_ratio = float(rng.uniform(5.0, 40.0))
            payee_age = int(rng.integers(1, 20))
            scam_reports = int(rng.choice([0, 1, 3, 6], p=[0.15, 0.25, 0.35, 0.25]))
            vel_cnt = int(rng.integers(2, 8))
            is_new_device = int(rng.random() < 0.15)
            is_odd_hour = int(rng.random() < 0.30)
            on_a_call = int(rng.random() < 0.35)
        else:  # kyc_expiry
            # KYC expiry phishing: new device or odd hour + young/reported payee + urgency
            is_new_payee = int(rng.random() < 0.92)
            amount_ratio = float(rng.uniform(3.0, 22.0))
            payee_age = int(rng.integers(1, 15))
            scam_reports = int(rng.choice([0, 1, 2, 5], p=[0.2, 0.25, 0.3, 0.25]))
            vel_cnt = int(rng.integers(0, 4))
            is_new_device = int(rng.random() < 0.72)
            is_odd_hour = int(rng.random() < 0.45)
            on_a_call = int(rng.random() < 0.55)

        amount_paise = baseline * amount_ratio
        log_amt = math.log1p(amount_paise)
        vel_amt_ratio = amount_ratio * (1 + vel_cnt * 0.7)
        X_list.append([
            is_new_payee, amount_ratio, log_amt, payee_age, scam_reports,
            vel_cnt, vel_amt_ratio, is_new_device, is_odd_hour, on_a_call,
        ])
        y_list.append(1)

    return np.array(X_list, dtype=np.float32), np.array(y_list, dtype=np.int32)


def train_and_save_model(model_path: Path = MODEL_PATH) -> xgb.Booster:
    """Train the Phase 2 XGBoost model on synthetic UPI scam data and save artifact."""
    X, y = generate_synthetic_training_data(n_samples=15000, seed=42)
    dtrain = xgb.DMatrix(X, label=y, feature_names=FEATURE_NAMES)
    params = {
        "objective": "binary:logistic",
        "eval_metric": "auc",
        "max_depth": 4,
        "eta": 0.08,
        "subsample": 0.85,
        "colsample_bytree": 0.85,
        "min_child_weight": 3,
        "nthread": 2,
        "seed": 42,
    }
    booster = xgb.train(params, dtrain, num_boost_round=90)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(model_path))
    return booster


def get_booster() -> xgb.Booster:
    global _booster
    if _booster is None:
        if MODEL_PATH.exists():
            b = xgb.Booster()
            b.load_model(str(MODEL_PATH))
            _booster = b
        else:
            _booster = train_and_save_model(MODEL_PATH)
        _booster.set_param({"nthread": 1})
    return _booster


def evaluate_xgboost(signals: RiskSignals) -> Tuple[int, str, List[str]]:
    """Run Phase 2 XGBoost inference in <1ms, returning 0-100 score, tier, and reason codes."""
    booster = get_booster()
    vec = np.array([signals.to_vector()], dtype=np.float32)
    prob = float(booster.inplace_predict(vec)[0])
    score = max(0, min(100, int(round(prob * 100.0))))
    tier = score_to_tier(score)

    # Derive explainable reason codes from active high-risk signals
    _, _, rule_reasons = evaluate_rules(signals)
    reasons = [f"ML_{r}" for r in rule_reasons[:4]] if rule_reasons else []
    if score >= 30 and not reasons:
        reasons.append("ML_ANOMALOUS_PATTERN")
    return score, tier, reasons

