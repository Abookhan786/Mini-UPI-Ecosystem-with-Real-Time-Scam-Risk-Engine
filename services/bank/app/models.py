"""SQLAlchemy models for Mock Bank accounts and ledger."""

from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Integer,
    String,
    UniqueConstraint,
)
from app.db import Base


def utcnow():
    return datetime.now(timezone.utc)


class BankAccount(Base):
    __tablename__ = "bank_accounts"

    id = Column(Integer, primary_key=True, index=True)
    vpa = Column(String(120), unique=True, nullable=False, index=True)
    account_holder_name = Column(String(150), nullable=False)
    account_number = Column(String(32), unique=True, nullable=False)
    upi_pin_hash = Column(String(255), nullable=False)
    balance_paise = Column(BigInteger, nullable=False, default=0)
    active = Column(Boolean, nullable=False, default=True)
    freeze_credit = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class BankLedgerEntry(Base):
    __tablename__ = "bank_ledger"
    __table_args__ = (
        UniqueConstraint("idempotency_key", "operation", name="uq_bank_idem_op"),
    )

    id = Column(Integer, primary_key=True, index=True)
    txn_id = Column(String(64), nullable=False, index=True)
    idempotency_key = Column(String(128), nullable=False, index=True)
    operation = Column(String(16), nullable=False)  # DEBIT, CREDIT, REVERSE
    vpa = Column(String(120), nullable=False, index=True)
    amount_paise = Column(BigInteger, nullable=False)
    balance_after_paise = Column(BigInteger, nullable=True)
    status = Column(String(16), nullable=False)  # SUCCESS, FAILED
    message = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

