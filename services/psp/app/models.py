"""PSP database models: Users, PayeeContacts, PayeeReputation, PaymentIntents, AuditLogs, SimulatorRuns."""

from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.db import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(120), unique=True, nullable=False, index=True)
    full_name = Column(String(150), nullable=False)
    phone = Column(String(20), nullable=False, default="")
    password_hash = Column(String(255), nullable=False)
    vpa = Column(String(120), unique=True, nullable=False, index=True)
    bank_code = Column(String(16), nullable=False, default="BANKA")
    role = Column(String(16), nullable=False, default="user")  # user, analyst
    known_devices = Column(JSON, nullable=False, default=list)
    avg_tx_amount_paise = Column(BigInteger, nullable=False, default=50000)
    tx_count = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    payees = relationship("PayeeContact", back_populates="user")
    payments = relationship("PaymentIntent", back_populates="user")


class PayeeContact(Base):
    __tablename__ = "payee_contacts"
    __table_args__ = (
        UniqueConstraint("user_id", "payee_vpa", name="uq_user_payee_vpa"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    payee_vpa = Column(String(120), nullable=False, index=True)
    payee_name = Column(String(150), nullable=False)
    bank_code = Column(String(16), nullable=False)
    account_age_days = Column(Integer, nullable=False, default=0)
    verified = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    user = relationship("User", back_populates="payees")


class PayeeReputation(Base):
    __tablename__ = "payee_reputation"

    vpa = Column(String(120), primary_key=True)
    scam_reports_count = Column(Integer, nullable=False, default=0)
    flagged_by_analyst = Column(Boolean, nullable=False, default=False)
    notes = Column(String(255), nullable=True)
    last_reported_at = Column(DateTime(timezone=True), nullable=True)


class PaymentIntent(Base):
    __tablename__ = "payment_intents"
    __table_args__ = (
        UniqueConstraint("user_id", "idempotency_key", name="uq_user_payment_idem"),
    )

    id = Column(String(64), primary_key=True, index=True)  # txn_id
    idempotency_key = Column(String(128), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    payer_vpa = Column(String(120), nullable=False)
    payee_vpa = Column(String(120), nullable=False, index=True)
    payee_name = Column(String(150), nullable=False)
    payee_bank = Column(String(16), nullable=False)
    amount_paise = Column(BigInteger, nullable=False)
    note = Column(String(255), nullable=True)

    # Telemetry & Context
    device_id = Column(String(64), nullable=False)
    is_new_device = Column(Boolean, nullable=False, default=False)
    on_a_call = Column(Boolean, nullable=False, default=False)
    tx_hour = Column(Integer, nullable=False, default=12)

    # Risk Engine outputs
    risk_score = Column(Integer, nullable=False, default=0)
    risk_tier = Column(String(16), nullable=False, default="LOW")  # LOW, MEDIUM, HIGH, CRITICAL
    rules_score = Column(Integer, nullable=False, default=0)
    ml_score = Column(Integer, nullable=False, default=0)
    reason_codes = Column(JSON, nullable=False, default=list)
    signal_snapshot = Column(JSON, nullable=False, default=dict)
    risk_latency_ms = Column(Float, nullable=False, default=0.0)

    # Flow state
    status = Column(
        String(24), nullable=False, default="AWAITING_PIN", index=True
    )  # AWAITING_PIN, WARNING_PENDING, COOLING_OFF, BLOCKED, SUCCESS, FAILED, REVERSED, CANCELLED
    cooling_off_until = Column(DateTime(timezone=True), nullable=True)
    warning_acknowledged = Column(Boolean, nullable=False, default=False)

    # Switch settlement info
    switch_rrn = Column(String(24), nullable=True)
    switch_message = Column(String(255), nullable=True)
    reversed = Column(Boolean, nullable=False, default=False)

    # Analyst review
    analyst_status = Column(
        String(24), nullable=False, default="NONE", index=True
    )  # NONE, PENDING_REVIEW, APPROVED, CONFIRMED_SCAM, FALSE_POSITIVE
    analyst_notes = Column(Text, nullable=True)
    reviewed_by = Column(String(64), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    user = relationship("User", back_populates="payments")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    payment_id = Column(String(64), nullable=True, index=True)
    user_id = Column(Integer, nullable=True, index=True)
    event_type = Column(String(32), nullable=False, index=True)
    risk_score = Column(Integer, nullable=True)
    risk_tier = Column(String(16), nullable=True)
    reason_codes = Column(JSON, nullable=False, default=list)
    actor = Column(String(64), nullable=False)
    details = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class SimulatorRun(Base):
    __tablename__ = "simulator_runs"

    id = Column(Integer, primary_key=True, index=True)
    total_transfers = Column(Integer, nullable=False)
    scam_transfers = Column(Integer, nullable=False)
    normal_transfers = Column(Integer, nullable=False)
    rules_metrics = Column(JSON, nullable=False)
    xgboost_metrics = Column(JSON, nullable=False)
    scam_breakdown = Column(JSON, nullable=False)
    avg_latency_ms = Column(Float, nullable=False, default=0.0)
    p99_latency_ms = Column(Float, nullable=False, default=0.0)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

