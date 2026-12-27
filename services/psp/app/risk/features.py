"""Feature extraction using Postgres history + Redis velocity counters."""

from dataclasses import dataclass
from datetime import datetime, timezone
import math
from typing import Dict, Optional

from sqlalchemy.orm import Session

from app.models import PayeeReputation, PaymentIntent, User
from app.rate_limit import get_redis


FEATURE_NAMES = [
    "is_new_payee",
    "amount_ratio",
    "log_amount_paise",
    "payee_account_age_days",
    "payee_scam_reports",
    "velocity_1h_count",
    "velocity_1h_amount_ratio",
    "is_new_device",
    "is_odd_hour",
    "on_a_call",
]


@dataclass
class RiskSignals:
    is_new_payee: int
    amount_ratio: float
    log_amount_paise: float
    payee_account_age_days: int
    payee_scam_reports: int
    velocity_1h_count: int
    velocity_1h_amount_ratio: float
    is_new_device: int
    is_odd_hour: int
    on_a_call: int

    def to_vector(self) -> list[float]:
        return [
            float(self.is_new_payee),
            float(self.amount_ratio),
            float(self.log_amount_paise),
            float(self.payee_account_age_days),
            float(self.payee_scam_reports),
            float(self.velocity_1h_count),
            float(self.velocity_1h_amount_ratio),
            float(self.is_new_device),
            float(self.is_odd_hour),
            float(self.on_a_call),
        ]

    def to_dict(self) -> Dict[str, float | int]:
        return {
            "is_new_payee": self.is_new_payee,
            "amount_ratio": round(self.amount_ratio, 3),
            "log_amount_paise": round(self.log_amount_paise, 3),
            "payee_account_age_days": self.payee_account_age_days,
            "payee_scam_reports": self.payee_scam_reports,
            "velocity_1h_count": self.velocity_1h_count,
            "velocity_1h_amount_ratio": round(self.velocity_1h_amount_ratio, 3),
            "is_new_device": self.is_new_device,
            "is_odd_hour": self.is_odd_hour,
            "on_a_call": self.on_a_call,
        }


# In-memory velocity fallback when Redis is absent (e.g. unit tests)
_mem_velocity: Dict[str, tuple[int, int, float]] = {}


def get_and_increment_velocity(
    user_id: int, amount_paise: int, increment: bool = True
) -> tuple[int, int]:
    """Return (prior_1h_count, prior_1h_amount_paise) and optionally increment counters in Redis."""
    client = get_redis()
    count_key = f"vel:{user_id}:1h:cnt"
    amt_key = f"vel:{user_id}:1h:amt"

    if client is not None:
        try:
            pipe = client.pipeline()
            pipe.get(count_key)
            pipe.get(amt_key)
            cnt_raw, amt_raw = pipe.execute()
            prior_cnt = int(cnt_raw or 0)
            prior_amt = int(amt_raw or 0)
            if increment:
                pipe = client.pipeline()
                pipe.incr(count_key)
                pipe.expire(count_key, 3600)
                pipe.incrby(amt_key, amount_paise)
                pipe.expire(amt_key, 3600)
                pipe.execute()
            return prior_cnt, prior_amt
        except Exception:
            pass

    now = datetime.now(timezone.utc).timestamp()
    cnt, amt, exp = _mem_velocity.get(str(user_id), (0, 0, now + 3600))
    if exp < now:
        cnt, amt, exp = 0, 0, now + 3600
    if increment:
        _mem_velocity[str(user_id)] = (cnt + 1, amt + amount_paise, exp)
    return cnt, amt


def extract_risk_signals(
    db: Session,
    user: User,
    payee_vpa: str,
    amount_paise: int,
    payee_account_age_days: int,
    device_id: str,
    on_a_call: bool,
    tx_hour: Optional[int] = None,
    increment_velocity: bool = True,
) -> RiskSignals:
    """Extract all 8+ real-time scam signals for a payment."""
    payee_vpa = payee_vpa.lower()

    # 1. New payee check: has user successfully paid this VPA before?
    prior_paid = (
        db.query(PaymentIntent.id)
        .filter(
            PaymentIntent.user_id == user.id,
            PaymentIntent.payee_vpa == payee_vpa,
            PaymentIntent.status == "SUCCESS",
        )
        .first()
    )
    is_new_payee = 0 if prior_paid is not None else 1

    # 2. Amount vs user's norm
    baseline = max(int(user.avg_tx_amount_paise or 50000), 20000)
    amount_ratio = float(amount_paise) / float(baseline)
    log_amount_paise = math.log1p(max(amount_paise, 0))

    # 3. Payee scam reports
    rep = db.query(PayeeReputation).filter(PayeeReputation.vpa == payee_vpa).first()
    payee_scam_reports = int(rep.scam_reports_count) if rep else 0

    # 4. Velocity from Redis
    vel_cnt, vel_amt = get_and_increment_velocity(
        user.id, amount_paise, increment=increment_velocity
    )
    vel_amt_ratio = float(vel_amt + amount_paise) / float(baseline)

    # 5. New device check
    known_devices = user.known_devices or []
    is_new_device = 0 if device_id in known_devices else 1

    # 6. Odd hour (00:00 - 05:59 local/IST)
    if tx_hour is None:
        # IST is UTC+5:30
        utc_now = datetime.now(timezone.utc)
        ist_minutes = (utc_now.hour * 60 + utc_now.minute + 330) % (24 * 60)
        tx_hour = ist_minutes // 60
    is_odd_hour = 1 if (0 <= tx_hour <= 5) else 0

    return RiskSignals(
        is_new_payee=is_new_payee,
        amount_ratio=amount_ratio,
        log_amount_paise=log_amount_paise,
        payee_account_age_days=max(0, int(payee_account_age_days)),
        payee_scam_reports=payee_scam_reports,
        velocity_1h_count=vel_cnt,
        velocity_1h_amount_ratio=vel_amt_ratio,
        is_new_device=is_new_device,
        is_odd_hour=is_odd_hour,
        on_a_call=1 if on_a_call else 0,
    )

