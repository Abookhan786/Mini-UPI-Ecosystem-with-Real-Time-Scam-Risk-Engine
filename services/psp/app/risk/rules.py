"""Phase 1: Weighted deterministic rules engine (0-100 score + reason codes)."""

from typing import List, Tuple
from app.risk.features import RiskSignals


def score_to_tier(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def evaluate_rules(signals: RiskSignals) -> Tuple[int, str, List[str]]:
    """Compute Phase 1 weighted rules score (0-100), risk tier, and reason codes."""
    score = 0
    reasons: List[str] = []

    if signals.on_a_call:
        score += 28
        reasons.append("ON_A_CALL")

    if signals.payee_scam_reports >= 5:
        score += 45
        reasons.append("PAYEE_MULTIPLE_SCAM_REPORTS")
    elif signals.payee_scam_reports >= 2:
        score += 34
        reasons.append("PAYEE_SCAM_REPORTS")
    elif signals.payee_scam_reports == 1:
        score += 22
        reasons.append("PAYEE_PRIOR_SCAM_REPORT")

    if signals.is_new_payee:
        score += 12
        reasons.append("NEW_PAYEE")

    if signals.payee_account_age_days <= 7:
        score += 18
        reasons.append("NEWLY_CREATED_PAYEE_ACCOUNT")
    elif signals.payee_account_age_days <= 30:
        score += 10
        reasons.append("YOUNG_PAYEE_ACCOUNT")

    if signals.amount_ratio >= 20.0:
        score += 28
        reasons.append("EXTREME_AMOUNT_VS_NORM")
    elif signals.amount_ratio >= 8.0:
        score += 20
        reasons.append("HIGH_AMOUNT_VS_NORM")
    elif signals.amount_ratio >= 3.0:
        score += 12
        reasons.append("ELEVATED_AMOUNT_VS_NORM")

    if signals.velocity_1h_count >= 6:
        score += 22
        reasons.append("HIGH_TRANSFER_VELOCITY")
    elif signals.velocity_1h_count >= 3:
        score += 12
        reasons.append("ELEVATED_TRANSFER_VELOCITY")

    if signals.is_new_device:
        score += 14
        reasons.append("NEW_DEVICE")

    if signals.is_odd_hour:
        score += 10
        reasons.append("ODD_HOUR")

    # Social-engineering synergy patterns
    if signals.on_a_call and signals.is_new_payee and signals.amount_ratio >= 3.0:
        score += 10
        reasons.append("CALL_NEW_PAYEE_HIGH_AMOUNT")

    if signals.is_new_device and signals.payee_account_age_days <= 14 and signals.is_new_payee:
        score += 10
        reasons.append("NEW_DEVICE_YOUNG_PAYEE")

    final_score = max(0, min(100, int(round(score))))
    tier = score_to_tier(final_score)
    return final_score, tier, reasons

