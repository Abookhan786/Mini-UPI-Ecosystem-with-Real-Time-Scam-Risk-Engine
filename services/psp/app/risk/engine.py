"""Unified Risk Engine orchestrator (<100ms target, Phase 1 rules + Phase 2 XGBoost)."""

from dataclasses import dataclass
import time
from typing import List, Optional

from sqlalchemy.orm import Session

from app.config import RISK_ENGINE_MODE
from app.models import User
from app.risk.features import RiskSignals, extract_risk_signals
from app.risk.ml import evaluate_xgboost
from app.risk.rules import evaluate_rules, score_to_tier


@dataclass
class RiskEvaluationResult:
    score: int
    tier: str
    rules_score: int
    ml_score: int
    reason_codes: List[str]
    signals: RiskSignals
    latency_ms: float


def score_signals(signals: RiskSignals, mode: str = RISK_ENGINE_MODE) -> RiskEvaluationResult:
    """Evaluate already-extracted RiskSignals using Phase 1, Phase 2, or hybrid."""
    t0 = time.perf_counter()
    rules_score, _, rules_reasons = evaluate_rules(signals)
    ml_score, _, ml_reasons = evaluate_xgboost(signals)

    if mode == "rules":
        final_score = rules_score
        reasons = rules_reasons
    elif mode == "xgboost":
        final_score = ml_score
        reasons = ml_reasons or rules_reasons
    else:
        # Hybrid: 50% Phase 1 rules + 50% Phase 2 XGBoost for balanced precision & explainability
        final_score = int(round(0.5 * rules_score + 0.5 * ml_score))
        reasons = list(dict.fromkeys(rules_reasons + [r.replace("ML_", "") for r in ml_reasons]))

    final_score = max(0, min(100, final_score))
    tier = score_to_tier(final_score)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return RiskEvaluationResult(
        score=final_score,
        tier=tier,
        rules_score=rules_score,
        ml_score=ml_score,
        reason_codes=reasons,
        signals=signals,
        latency_ms=latency_ms,
    )


def evaluate_payment_risk(
    db: Session,
    user: User,
    payee_vpa: str,
    amount_paise: int,
    payee_account_age_days: int,
    device_id: str,
    on_a_call: bool,
    tx_hour: Optional[int] = None,
    increment_velocity: bool = True,
    mode: str = RISK_ENGINE_MODE,
) -> RiskEvaluationResult:
    """Extract signals and score a payment in real time."""
    t0 = time.perf_counter()
    signals = extract_risk_signals(
        db=db,
        user=user,
        payee_vpa=payee_vpa,
        amount_paise=amount_paise,
        payee_account_age_days=payee_account_age_days,
        device_id=device_id,
        on_a_call=on_a_call,
        tx_hour=tx_hour,
        increment_velocity=increment_velocity,
    )
    res = score_signals(signals, mode=mode)
    res.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return res

