"""SQLAlchemy models for Mock NPCI Switch transaction log."""

from datetime import datetime, timezone
from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, String
from app.db import Base


def utcnow():
    return datetime.now(timezone.utc)


class SwitchTransaction(Base):
    __tablename__ = "switch_transactions"

    id = Column(Integer, primary_key=True, index=True)
    txn_id = Column(String(64), unique=True, nullable=False, index=True)
    idempotency_key = Column(String(128), unique=True, nullable=False, index=True)
    rrn = Column(String(24), unique=True, nullable=False, index=True)
    payer_vpa = Column(String(120), nullable=False, index=True)
    payee_vpa = Column(String(120), nullable=False, index=True)
    amount_paise = Column(BigInteger, nullable=False)
    payer_bank = Column(String(32), nullable=False)
    payee_bank = Column(String(32), nullable=False)
    status = Column(String(24), nullable=False, default="INITIATED")  # INITIATED, SUCCESS, FAILED, REVERSED
    message = Column(String(255), nullable=False, default="")
    failure_reason = Column(String(255), nullable=True)
    reversed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

