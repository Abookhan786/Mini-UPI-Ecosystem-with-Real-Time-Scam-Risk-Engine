"""Payments router: initiate (VPA validate + risk engine), warning ack, execute (PIN -> Switch), status, history, report."""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.config import COOLING_OFF_SECONDS, PAY_RATE_LIMIT_PER_MIN, RISK_ENGINE_MODE
from app.db import get_db
from app.models import AuditLog, PayeeReputation, PaymentIntent, User
from app.rate_limit import enforce_rate_limit
from app.risk.engine import evaluate_payment_risk
from app.switch_client import switch_pay, switch_txn_status, switch_validate_address
from shared.models import SwitchPayRequest

router = APIRouter(prefix="/api/payments", tags=["payments"])


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class InitiatePaymentRequest(BaseModel):
    payee_vpa: str = Field(..., min_length=3, max_length=120)
    amount_paise: int = Field(..., gt=0, le=100000000)
    note: Optional[str] = Field(default=None, max_length=255)
    device_id: str = Field(default="web-device-1", max_length=64)
    on_a_call: bool = False
    tx_hour: Optional[int] = Field(default=None, ge=0, le=23)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    risk_mode: Optional[str] = Field(default=None, pattern="^(rules|xgboost|hybrid)$")


class ExecutePaymentRequest(BaseModel):
    upi_pin: str = Field(..., pattern="^\\d{4,6}$")
    simulate_credit_failure: bool = False


class ReportScamRequest(BaseModel):
    reason: str = Field(default="User reported suspected scam", max_length=255)


class PaymentIntentResponse(BaseModel):
    id: str
    idempotency_key: str
    payer_vpa: str
    payee_vpa: str
    payee_name: str
    payee_bank: str
    amount_paise: int
    note: Optional[str]
    device_id: str
    is_new_device: bool
    on_a_call: bool
    tx_hour: int
    risk_score: int
    risk_tier: str
    rules_score: int
    ml_score: int
    reason_codes: list[str]
    signal_snapshot: dict
    risk_latency_ms: float
    status: str
    cooling_off_until: Optional[str] = None
    cooling_off_remaining_seconds: int = 0
    warning_acknowledged: bool
    switch_rrn: Optional[str] = None
    switch_message: Optional[str] = None
    reversed: bool = False
    analyst_status: str
    created_at: str
    updated_at: str


def _to_response(p: PaymentIntent) -> PaymentIntentResponse:
    now = datetime.now(timezone.utc)
    cool_until = _ensure_utc(p.cooling_off_until)
    remaining = 0
    if p.status == "COOLING_OFF" and cool_until and cool_until > now:
        remaining = max(0, int((cool_until - now).total_seconds()) + 1)

    return PaymentIntentResponse(
        id=p.id,
        idempotency_key=p.idempotency_key,
        payer_vpa=p.payer_vpa,
        payee_vpa=p.payee_vpa,
        payee_name=p.payee_name,
        payee_bank=p.payee_bank,
        amount_paise=p.amount_paise,
        note=p.note,
        device_id=p.device_id,
        is_new_device=p.is_new_device,
        on_a_call=p.on_a_call,
        tx_hour=p.tx_hour,
        risk_score=p.risk_score,
        risk_tier=p.risk_tier,
        rules_score=p.rules_score,
        ml_score=p.ml_score,
        reason_codes=p.reason_codes or [],
        signal_snapshot=p.signal_snapshot or {},
        risk_latency_ms=p.risk_latency_ms,
        status=p.status,
        cooling_off_until=cool_until.isoformat() if cool_until else None,
        cooling_off_remaining_seconds=remaining,
        warning_acknowledged=p.warning_acknowledged,
        switch_rrn=p.switch_rrn,
        switch_message=p.switch_message,
        reversed=p.reversed,
        analyst_status=p.analyst_status,
        created_at=_ensure_utc(p.created_at).isoformat(),
        updated_at=_ensure_utc(p.updated_at).isoformat(),
    )


def _get_owned_payment(db: Session, payment_id: str, user: User, allow_analyst: bool = False) -> PaymentIntent:
    p = db.query(PaymentIntent).filter(PaymentIntent.id == payment_id).first()
    if not p:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Payment not found")
    if p.user_id != user.id and not (allow_analyst and user.role == "analyst"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this payment")
    return p


@router.post("/initiate", response_model=PaymentIntentResponse)
async def initiate_payment(
    req: InitiatePaymentRequest,
    idempotency_key_header: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    enforce_rate_limit(f"pay_init:{current_user.id}", max_requests=PAY_RATE_LIMIT_PER_MIN, window_seconds=60)

    idem_key = (idempotency_key_header or req.idempotency_key or uuid.uuid4().hex).strip()
    existing = (
        db.query(PaymentIntent)
        .filter(
            PaymentIntent.user_id == current_user.id,
            PaymentIntent.idempotency_key == idem_key,
        )
        .first()
    )
    if existing:
        return _to_response(existing)

    payee_vpa = req.payee_vpa.lower().strip()
    if payee_vpa == current_user.vpa:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payer and payee VPA cannot be identical",
        )

    # Step 2: Validate payee VPA through Mock NPCI Switch
    try:
        val = await switch_validate_address(payee_vpa)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Switch validation error: {exc}",
        )

    if not val.valid or not val.account_holder_name or not val.bank_code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=val.reason or "Invalid or inactive payee VPA",
        )

    # Step 3: Score payment with real-time Risk Engine (<100ms)
    now = datetime.now(timezone.utc)
    if req.tx_hour is not None:
        effective_hour = req.tx_hour
    else:
        ist_minutes = (now.hour * 60 + now.minute + 330) % (24 * 60)
        effective_hour = ist_minutes // 60

    mode = req.risk_mode or RISK_ENGINE_MODE
    risk_res = evaluate_payment_risk(
        db=db,
        user=current_user,
        payee_vpa=payee_vpa,
        amount_paise=req.amount_paise,
        payee_account_age_days=val.account_age_days,
        device_id=req.device_id,
        on_a_call=req.on_a_call,
        tx_hour=effective_hour,
        increment_velocity=True,
        mode=mode,
    )

    # Step 4: Map risk tier to action
    cooling_until = None
    analyst_status = "NONE"
    if risk_res.tier == "LOW":
        flow_status = "AWAITING_PIN"
    elif risk_res.tier == "MEDIUM":
        flow_status = "WARNING_PENDING"
        analyst_status = "PENDING_REVIEW"
    elif risk_res.tier == "HIGH":
        flow_status = "COOLING_OFF"
        cooling_until = now + timedelta(seconds=COOLING_OFF_SECONDS)
        analyst_status = "PENDING_REVIEW"
    else:
        flow_status = "BLOCKED"
        analyst_status = "PENDING_REVIEW"

    txn_id = f"txn_{uuid.uuid4().hex[:16]}"
    payment = PaymentIntent(
        id=txn_id,
        idempotency_key=idem_key,
        user_id=current_user.id,
        payer_vpa=current_user.vpa,
        payee_vpa=payee_vpa,
        payee_name=val.account_holder_name,
        payee_bank=val.bank_code,
        amount_paise=req.amount_paise,
        note=req.note,
        device_id=req.device_id,
        is_new_device=bool(risk_res.signals.is_new_device),
        on_a_call=req.on_a_call,
        tx_hour=effective_hour,
        risk_score=risk_res.score,
        risk_tier=risk_res.tier,
        rules_score=risk_res.rules_score,
        ml_score=risk_res.ml_score,
        reason_codes=risk_res.reason_codes,
        signal_snapshot=risk_res.signals.to_dict(),
        risk_latency_ms=risk_res.latency_ms,
        status=flow_status,
        cooling_off_until=cooling_until,
        warning_acknowledged=False,
        analyst_status=analyst_status,
    )
    db.add(payment)
    db.add(
        AuditLog(
            payment_id=txn_id,
            user_id=current_user.id,
            event_type=f"RISK_{risk_res.tier}",
            risk_score=risk_res.score,
            risk_tier=risk_res.tier,
            reason_codes=risk_res.reason_codes,
            actor="risk_engine",
            details={
                "rules_score": risk_res.rules_score,
                "ml_score": risk_res.ml_score,
                "latency_ms": risk_res.latency_ms,
                "signals": risk_res.signals.to_dict(),
                "flow_status": flow_status,
            },
        )
    )
    db.commit()
    db.refresh(payment)
    return _to_response(payment)


@router.post("/{payment_id}/acknowledge-warning", response_model=PaymentIntentResponse)
def acknowledge_warning(
    payment_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    payment = _get_owned_payment(db, payment_id, current_user)
    if payment.status == "WARNING_PENDING":
        payment.warning_acknowledged = True
        payment.status = "AWAITING_PIN"
        db.add(
            AuditLog(
                payment_id=payment.id,
                user_id=current_user.id,
                event_type="WARNING_ACKNOWLEDGED",
                risk_score=payment.risk_score,
                risk_tier=payment.risk_tier,
                reason_codes=payment.reason_codes or [],
                actor=current_user.username,
                details={"note": "User acknowledged medium-risk warning"},
            )
        )
        db.commit()
        db.refresh(payment)
    return _to_response(payment)


@router.post("/{payment_id}/execute", response_model=PaymentIntentResponse)
async def execute_payment(
    payment_id: str,
    req: ExecutePaymentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    enforce_rate_limit(f"pay_exec:{current_user.id}", max_requests=PAY_RATE_LIMIT_PER_MIN, window_seconds=60)
    payment = _get_owned_payment(db, payment_id, current_user)

    # Idempotent replay if already settled/failed/reversed
    if payment.status in ("SUCCESS", "FAILED", "REVERSED"):
        return _to_response(payment)

    if payment.status == "CANCELLED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Payment has already been cancelled",
        )

    if payment.status == "BLOCKED" or payment.analyst_status == "CONFIRMED_SCAM":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Payment blocked due to critical scam risk",
        )

    if payment.status == "WARNING_PENDING" and not payment.warning_acknowledged:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Medium-risk warning must be acknowledged before entering UPI PIN",
        )

    if payment.status == "COOLING_OFF":
        now = datetime.now(timezone.utc)
        cool_until = _ensure_utc(payment.cooling_off_until)
        if cool_until and now < cool_until and payment.analyst_status != "APPROVED":
            remaining = int((cool_until - now).total_seconds()) + 1
            raise HTTPException(
                status_code=status.HTTP_425_TOO_EARLY,
                detail=f"Cooling-off hold active. Wait {remaining}s before retrying.",
            )

    # Step 5 & 6: Send signed pay request to Mock NPCI Switch
    sw_req = SwitchPayRequest(
        txn_id=payment.id,
        idempotency_key=payment.idempotency_key,
        payer_vpa=payment.payer_vpa,
        payee_vpa=payment.payee_vpa,
        amount_paise=payment.amount_paise,
        upi_pin=req.upi_pin,
        note=payment.note,
        simulate_credit_failure=req.simulate_credit_failure,
    )
    try:
        sw_resp = await switch_pay(sw_req)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Switch payment execution failed: {exc}",
        )

    payment.status = sw_resp.status
    payment.switch_rrn = sw_resp.rrn
    payment.switch_message = sw_resp.message
    payment.reversed = sw_resp.reversed

    if sw_resp.status == "SUCCESS":
        # Update user's behavioral baseline and known devices
        old_cnt = current_user.tx_count or 0
        old_avg = current_user.avg_tx_amount_paise or 50000
        new_cnt = old_cnt + 1
        current_user.tx_count = new_cnt
        current_user.avg_tx_amount_paise = int(
            ((old_avg * old_cnt) + payment.amount_paise) / max(new_cnt, 1)
        )
        known = list(current_user.known_devices or [])
        if payment.device_id not in known:
            known.append(payment.device_id)
            current_user.known_devices = known

    db.add(
        AuditLog(
            payment_id=payment.id,
            user_id=current_user.id,
            event_type=f"PAY_{sw_resp.status}",
            risk_score=payment.risk_score,
            risk_tier=payment.risk_tier,
            reason_codes=payment.reason_codes or [],
            actor=current_user.username,
            details={
                "rrn": sw_resp.rrn,
                "message": sw_resp.message,
                "reversed": sw_resp.reversed,
            },
        )
    )
    db.commit()
    db.refresh(payment)
    return _to_response(payment)


@router.post("/{payment_id}/cancel", response_model=PaymentIntentResponse)
def cancel_payment(
    payment_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    payment = _get_owned_payment(db, payment_id, current_user)
    if payment.status in ("SUCCESS", "REVERSED", "FAILED"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel finalized payment in status {payment.status}",
        )
    payment.status = "CANCELLED"
    db.add(
        AuditLog(
            payment_id=payment.id,
            user_id=current_user.id,
            event_type="PAYMENT_CANCELLED",
            risk_score=payment.risk_score,
            risk_tier=payment.risk_tier,
            reason_codes=payment.reason_codes or [],
            actor=current_user.username,
            details={"note": "User cancelled payment before settlement"},
        )
    )
    db.commit()
    db.refresh(payment)
    return _to_response(payment)


@router.get("/{payment_id}/status", response_model=PaymentIntentResponse)
async def get_payment_status(
    payment_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    payment = _get_owned_payment(db, payment_id, current_user, allow_analyst=True)
    if payment.switch_rrn:
        try:
            sw = await switch_txn_status(payment.id)
            payment.status = sw.status
            payment.reversed = sw.reversed
            if sw.failure_reason:
                payment.switch_message = sw.failure_reason
            db.commit()
            db.refresh(payment)
        except Exception:
            pass
    return _to_response(payment)


@router.get("", response_model=List[PaymentIntentResponse])
def list_my_payments(
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(PaymentIntent)
        .filter(PaymentIntent.user_id == current_user.id)
        .order_by(PaymentIntent.created_at.desc())
        .limit(min(limit, 200))
        .all()
    )
    return [_to_response(r) for r in rows]


@router.post("/{payment_id}/report-scam", response_model=PaymentIntentResponse)
def report_scam(
    payment_id: str,
    req: ReportScamRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    payment = _get_owned_payment(db, payment_id, current_user)
    rep = db.query(PayeeReputation).filter(PayeeReputation.vpa == payment.payee_vpa).first()
    if not rep:
        rep = PayeeReputation(
            vpa=payment.payee_vpa,
            scam_reports_count=1,
            flagged_by_analyst=False,
            notes=req.reason,
            last_reported_at=datetime.now(timezone.utc),
        )
        db.add(rep)
    else:
        rep.scam_reports_count += 1
        rep.notes = req.reason
        rep.last_reported_at = datetime.now(timezone.utc)

    if payment.analyst_status == "NONE":
        payment.analyst_status = "PENDING_REVIEW"

    db.add(
        AuditLog(
            payment_id=payment.id,
            user_id=current_user.id,
            event_type="USER_SCAM_REPORT",
            risk_score=payment.risk_score,
            risk_tier=payment.risk_tier,
            reason_codes=payment.reason_codes or [],
            actor=current_user.username,
            details={"payee_vpa": payment.payee_vpa, "reason": req.reason},
        )
    )
    db.commit()
    db.refresh(payment)
    return _to_response(payment)
