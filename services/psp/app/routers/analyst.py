"""Analyst dashboard router: review flagged payments, audit logs, reputation, and simulator metrics."""

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import require_analyst
from app.db import get_db
from app.models import AuditLog, PayeeReputation, PaymentIntent, SimulatorRun, User
from app.routers.payments import PaymentIntentResponse, _to_response

router = APIRouter(prefix="/api/analyst", tags=["analyst"])


class AnalystDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVED|CONFIRMED_SCAM|FALSE_POSITIVE)$")
    notes: str = Field(default="", max_length=500)


class AuditLogResponse(BaseModel):
    id: int
    payment_id: Optional[str]
    user_id: Optional[int]
    event_type: str
    risk_score: Optional[int]
    risk_tier: Optional[str]
    reason_codes: list[str]
    actor: str
    details: dict
    created_at: str


@router.get("/flagged", response_model=List[PaymentIntentResponse])
def list_flagged_payments(
    tier: Optional[str] = Query(default=None),
    analyst_status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, le=500),
    _analyst: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    q = db.query(PaymentIntent).filter(
        (PaymentIntent.risk_tier.in_(["MEDIUM", "HIGH", "CRITICAL"]))
        | (PaymentIntent.analyst_status != "NONE")
    )
    if tier:
        q = q.filter(PaymentIntent.risk_tier == tier.upper())
    if analyst_status:
        q = q.filter(PaymentIntent.analyst_status == analyst_status.upper())

    rows = q.order_by(PaymentIntent.created_at.desc()).limit(limit).all()
    return [_to_response(r) for r in rows]


@router.post("/payments/{payment_id}/decision", response_model=PaymentIntentResponse)
def submit_analyst_decision(
    payment_id: str,
    req: AnalystDecisionRequest,
    analyst: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    payment = db.query(PaymentIntent).filter(PaymentIntent.id == payment_id).first()
    if not payment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Payment not found")

    now = datetime.now(timezone.utc)
    payment.analyst_status = req.decision
    payment.analyst_notes = req.notes
    payment.reviewed_by = analyst.username
    payment.reviewed_at = now

    if req.decision == "CONFIRMED_SCAM":
        if payment.status in ("AWAITING_PIN", "WARNING_PENDING", "COOLING_OFF"):
            payment.status = "BLOCKED"
        rep = db.query(PayeeReputation).filter(PayeeReputation.vpa == payment.payee_vpa).first()
        if not rep:
            db.add(
                PayeeReputation(
                    vpa=payment.payee_vpa,
                    scam_reports_count=1,
                    flagged_by_analyst=True,
                    notes=req.notes or "Confirmed scam by analyst",
                    last_reported_at=now,
                )
            )
        else:
            rep.scam_reports_count += 1
            rep.flagged_by_analyst = True
            if req.notes:
                rep.notes = req.notes
            rep.last_reported_at = now

    db.add(
        AuditLog(
            payment_id=payment.id,
            user_id=payment.user_id,
            event_type="ANALYST_DECISION",
            risk_score=payment.risk_score,
            risk_tier=payment.risk_tier,
            reason_codes=payment.reason_codes or [],
            actor=analyst.username,
            details={"decision": req.decision, "notes": req.notes},
        )
    )
    db.commit()
    db.refresh(payment)
    return _to_response(payment)


@router.get("/audit-logs", response_model=List[AuditLogResponse])
def list_audit_logs(
    limit: int = Query(default=100, le=500),
    _analyst: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        AuditLogResponse(
            id=l.id,
            payment_id=l.payment_id,
            user_id=l.user_id,
            event_type=l.event_type,
            risk_score=l.risk_score,
            risk_tier=l.risk_tier,
            reason_codes=l.reason_codes or [],
            actor=l.actor,
            details=l.details or {},
            created_at=l.created_at.isoformat(),
        )
        for l in logs
    ]


@router.get("/reputation")
def list_reputation(
    _analyst: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    reps = db.query(PayeeReputation).order_by(PayeeReputation.scam_reports_count.desc()).all()
    return [
        {
            "vpa": r.vpa,
            "scam_reports_count": r.scam_reports_count,
            "flagged_by_analyst": r.flagged_by_analyst,
            "notes": r.notes,
            "last_reported_at": r.last_reported_at.isoformat() if r.last_reported_at else None,
        }
        for r in reps
    ]


@router.get("/metrics")
def get_metrics(
    _analyst: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    total = db.query(PaymentIntent).count()
    blocked = db.query(PaymentIntent).filter(PaymentIntent.status == "BLOCKED").count()
    cooling = db.query(PaymentIntent).filter(PaymentIntent.status == "COOLING_OFF").count()
    pending_review = (
        db.query(PaymentIntent).filter(PaymentIntent.analyst_status == "PENDING_REVIEW").count()
    )
    by_tier = {}
    for t in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        by_tier[t] = db.query(PaymentIntent).filter(PaymentIntent.risk_tier == t).count()

    latest_sim = db.query(SimulatorRun).order_by(SimulatorRun.created_at.desc()).first()
    sim_data = None
    if latest_sim:
        sim_data = {
            "id": latest_sim.id,
            "total_transfers": latest_sim.total_transfers,
            "scam_transfers": latest_sim.scam_transfers,
            "normal_transfers": latest_sim.normal_transfers,
            "rules_metrics": latest_sim.rules_metrics,
            "xgboost_metrics": latest_sim.xgboost_metrics,
            "scam_breakdown": latest_sim.scam_breakdown,
            "avg_latency_ms": latest_sim.avg_latency_ms,
            "p99_latency_ms": latest_sim.p99_latency_ms,
            "created_at": latest_sim.created_at.isoformat(),
        }

    return {
        "live_payments": {
            "total": total,
            "blocked": blocked,
            "cooling_off": cooling,
            "pending_review": pending_review,
            "by_tier": by_tier,
        },
        "latest_simulation": sim_data,
    }


class SaveSimulationRequest(BaseModel):
    total_transfers: int
    scam_transfers: int
    normal_transfers: int
    rules_metrics: dict
    xgboost_metrics: dict
    scam_breakdown: dict
    avg_latency_ms: float
    p99_latency_ms: float


@router.post("/simulations")
def save_simulation_run(
    req: SaveSimulationRequest,
    _analyst: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    run = SimulatorRun(
        total_transfers=req.total_transfers,
        scam_transfers=req.scam_transfers,
        normal_transfers=req.normal_transfers,
        rules_metrics=req.rules_metrics,
        xgboost_metrics=req.xgboost_metrics,
        scam_breakdown=req.scam_breakdown,
        avg_latency_ms=req.avg_latency_ms,
        p99_latency_ms=req.p99_latency_ms,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return {"id": run.id, "created_at": run.created_at.isoformat()}
