"""Mock Bank FastAPI application (handles accounts, PIN verification, debit, credit, reverse)."""

import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

import redis
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import Base, SessionLocal, engine, get_db
from app.models import BankAccount, BankLedgerEntry
from shared.hmac_auth import ReplayGuard, verify_hmac_request
from shared.models import (
    BankAccountLookupResponse,
    BankCreditRequest,
    BankDebitRequest,
    BankOperationResponse,
    BankReverseRequest,
)
from shared.security import hash_secret, verify_secret

BANK_CODE = os.getenv("BANK_CODE", "BANKA")
BANK_VPA_SUFFIX = os.getenv("BANK_VPA_SUFFIX", "banka")
BANK_IFSC = os.getenv("BANK_IFSC", "BNKA0000001")
_DEFAULT_SWITCH_SECRET = (
    "hmac-switch-banka-secret-1a2b3c4d5e6f"
    if BANK_CODE == "BANKA"
    else "hmac-switch-bankb-secret-6f5e4d3c2b1a"
)
HMAC_SECRET_SWITCH = os.getenv("HMAC_SECRET", _DEFAULT_SWITCH_SECRET)
HMAC_SECRET_PSP = os.getenv("HMAC_SECRET_PSP", "hmac-psp-bank-secret-7a8b9c0d1e2f")
HMAC_MAX_SKEW_SECONDS = int(os.getenv("HMAC_MAX_SKEW_SECONDS", "60"))
REDIS_URL = os.getenv("REDIS_URL", "")

_redis_client = None
if REDIS_URL:
    try:
        _redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    except Exception:
        _redis_client = None

replay_guard = ReplayGuard(redis_client=_redis_client, ttl_seconds=HMAC_MAX_SKEW_SECONDS * 2)

ALLOWED_SECRETS = {
    "switch": HMAC_SECRET_SWITCH,
    "psp": HMAC_SECRET_PSP,
}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _mask_account(acct_num: str) -> str:
    if len(acct_num) <= 4:
        return "XXXX"
    return "X" * (len(acct_num) - 4) + acct_num[-4:]


def seed_bank_accounts(db: Session):
    """Seed realistic synthetic bank accounts for the configured bank."""
    now = datetime.now(timezone.utc)
    if BANK_CODE == "BANKA":
        seeds = [
            ("arjun@banka", "Arjun Mehta", "100100010001", "1234", 15000000, 420, False),
            ("priya@banka", "Priya Nair", "100100010002", "2345", 8500000, 310, False),
            ("rohan@banka", "Rohan Kulkarni", "100100010003", "3456", 22000000, 540, False),
            ("chai.corner@banka", "Chai Corner Express", "100100010004", "4567", 3500000, 600, False),
            ("scam.kyc@banka", "KYC Verification Desk", "100100010005", "9999", 500000, 4, False),
            ("frozen@banka", "Frozen Test Account", "100100010006", "1111", 100000, 200, True),
        ]
    else:
        seeds = [
            ("neha@bankb", "Neha Sharma", "200200020001", "1234", 12500000, 380, False),
            ("vikram@bankb", "Vikram Rao", "200200020002", "2345", 9400000, 290, False),
            ("ananya@bankb", "Ananya Verma", "200200020003", "3456", 18000000, 490, False),
            ("fresh.mart@bankb", "Fresh Mart Superstore", "200200020004", "4567", 6500000, 720, False),
            ("scam.invest@bankb", "Alpha Returns Capital", "200200020005", "8888", 900000, 3, False),
            ("scam.officer@bankb", "Bank Security Nodal", "200200020006", "7777", 400000, 2, False),
            ("frozen@bankb", "Frozen Beneficiary Account", "200200020007", "1111", 100000, 180, True),
        ]

    for vpa, name, acct_no, pin, balance, age_days, freeze_credit in seeds:
        existing = db.query(BankAccount).filter(BankAccount.vpa == vpa).first()
        if not existing:
            db.add(
                BankAccount(
                    vpa=vpa,
                    account_holder_name=name,
                    account_number=acct_no,
                    upi_pin_hash=hash_secret(pin),
                    balance_paise=balance,
                    active=True,
                    freeze_credit=freeze_credit,
                    created_at=now - timedelta(days=age_days),
                )
            )
    db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_bank_accounts(db)
    finally:
        db.close()
    yield


app = FastAPI(title=f"Mock Bank ({BANK_CODE})", lifespan=lifespan)


async def require_hmac(request: Request) -> str:
    body = await request.body()
    return verify_hmac_request(
        request=request,
        body=body,
        allowed_secrets=ALLOWED_SECRETS,
        replay_guard=replay_guard,
        max_skew_seconds=HMAC_MAX_SKEW_SECONDS,
    )


class ProvisionAccountRequest(BaseModel):
    vpa: str
    account_holder_name: str
    upi_pin: str = Field(..., min_length=4, max_length=6)
    initial_balance_paise: int = Field(default=5000000, ge=0)
    account_age_days: int = Field(default=0, ge=0)


class BalanceResponse(BaseModel):
    vpa: str
    bank_code: str
    balance_paise: int
    account_number_masked: str
    active: bool


@app.get("/health")
def health():
    return {"status": "ok", "bank_code": BANK_CODE, "vpa_suffix": BANK_VPA_SUFFIX}


@app.get("/accounts/lookup", response_model=BankAccountLookupResponse)
def lookup_account(
    vpa: str = Query(...),
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    acct = db.query(BankAccount).filter(BankAccount.vpa == vpa.lower()).first()
    if not acct:
        return BankAccountLookupResponse(
            found=False,
            vpa=vpa.lower(),
            bank_code=BANK_CODE,
            ifsc=BANK_IFSC,
            active=False,
        )
    age_days = max(0, (datetime.now(timezone.utc) - _ensure_utc(acct.created_at)).days)
    return BankAccountLookupResponse(
        found=True,
        vpa=acct.vpa,
        account_holder_name=acct.account_holder_name,
        account_number_masked=_mask_account(acct.account_number),
        account_age_days=age_days,
        bank_code=BANK_CODE,
        ifsc=BANK_IFSC,
        active=acct.active,
    )


@app.get("/accounts/{vpa}/balance", response_model=BalanceResponse)
def get_balance(
    vpa: str,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    acct = db.query(BankAccount).filter(BankAccount.vpa == vpa.lower()).first()
    if not acct:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    return BalanceResponse(
        vpa=acct.vpa,
        bank_code=BANK_CODE,
        balance_paise=acct.balance_paise,
        account_number_masked=_mask_account(acct.account_number),
        active=acct.active,
    )


@app.post("/accounts/provision", response_model=BalanceResponse)
def provision_account(
    req: ProvisionAccountRequest,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    vpa = req.vpa.lower()
    existing = db.query(BankAccount).filter(BankAccount.vpa == vpa).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="VPA already exists")

    prefix = "1001" if BANK_CODE == "BANKA" else "2002"
    acct_no = f"{prefix}{uuid.uuid4().hex[:10].upper()}"
    acct = BankAccount(
        vpa=vpa,
        account_holder_name=req.account_holder_name,
        account_number=acct_no,
        upi_pin_hash=hash_secret(req.upi_pin),
        balance_paise=req.initial_balance_paise,
        active=True,
        freeze_credit=False,
        created_at=datetime.now(timezone.utc) - timedelta(days=req.account_age_days),
    )
    db.add(acct)
    db.commit()
    db.refresh(acct)
    return BalanceResponse(
        vpa=acct.vpa,
        bank_code=BANK_CODE,
        balance_paise=acct.balance_paise,
        account_number_masked=_mask_account(acct.account_number),
        active=acct.active,
    )


@app.post("/debit", response_model=BankOperationResponse)
def debit_account(
    req: BankDebitRequest,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    vpa = req.vpa.lower()
    # Idempotency check
    existing_ledger = (
        db.query(BankLedgerEntry)
        .filter(
            BankLedgerEntry.idempotency_key == req.idempotency_key,
            BankLedgerEntry.operation == "DEBIT",
        )
        .first()
    )
    if existing_ledger:
        return BankOperationResponse(
            success=existing_ledger.status == "SUCCESS",
            txn_id=existing_ledger.txn_id,
            bank_code=BANK_CODE,
            vpa=existing_ledger.vpa,
            operation="DEBIT",
            balance_paise=existing_ledger.balance_after_paise,
            message=existing_ledger.message,
        )

    stmt = select(BankAccount).where(BankAccount.vpa == vpa).with_for_update()
    acct = db.execute(stmt).scalar_one_or_none()
    if not acct or not acct.active:
        entry = BankLedgerEntry(
            txn_id=req.txn_id,
            idempotency_key=req.idempotency_key,
            operation="DEBIT",
            vpa=vpa,
            amount_paise=req.amount_paise,
            balance_after_paise=None,
            status="FAILED",
            message="Payer account not found or inactive",
        )
        db.add(entry)
        db.commit()
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="DEBIT",
            message=entry.message,
        )

    if not verify_secret(acct.upi_pin_hash, req.upi_pin):
        entry = BankLedgerEntry(
            txn_id=req.txn_id,
            idempotency_key=req.idempotency_key,
            operation="DEBIT",
            vpa=vpa,
            amount_paise=req.amount_paise,
            balance_after_paise=acct.balance_paise,
            status="FAILED",
            message="Invalid UPI PIN",
        )
        db.add(entry)
        db.commit()
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="DEBIT",
            balance_paise=acct.balance_paise,
            message="Invalid UPI PIN",
        )

    if acct.balance_paise < req.amount_paise:
        entry = BankLedgerEntry(
            txn_id=req.txn_id,
            idempotency_key=req.idempotency_key,
            operation="DEBIT",
            vpa=vpa,
            amount_paise=req.amount_paise,
            balance_after_paise=acct.balance_paise,
            status="FAILED",
            message="Insufficient funds",
        )
        db.add(entry)
        db.commit()
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="DEBIT",
            balance_paise=acct.balance_paise,
            message="Insufficient funds",
        )

    acct.balance_paise -= req.amount_paise
    entry = BankLedgerEntry(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        operation="DEBIT",
        vpa=vpa,
        amount_paise=req.amount_paise,
        balance_after_paise=acct.balance_paise,
        status="SUCCESS",
        message="Debited successfully",
    )
    db.add(entry)
    db.commit()

    return BankOperationResponse(
        success=True,
        txn_id=req.txn_id,
        bank_code=BANK_CODE,
        vpa=vpa,
        operation="DEBIT",
        balance_paise=acct.balance_paise,
        message="Debited successfully",
    )


@app.post("/credit", response_model=BankOperationResponse)
def credit_account(
    req: BankCreditRequest,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    vpa = req.vpa.lower()
    existing_ledger = (
        db.query(BankLedgerEntry)
        .filter(
            BankLedgerEntry.idempotency_key == req.idempotency_key,
            BankLedgerEntry.operation == "CREDIT",
        )
        .first()
    )
    if existing_ledger:
        return BankOperationResponse(
            success=existing_ledger.status == "SUCCESS",
            txn_id=existing_ledger.txn_id,
            bank_code=BANK_CODE,
            vpa=existing_ledger.vpa,
            operation="CREDIT",
            balance_paise=existing_ledger.balance_after_paise,
            message=existing_ledger.message,
        )

    stmt = select(BankAccount).where(BankAccount.vpa == vpa).with_for_update()
    acct = db.execute(stmt).scalar_one_or_none()
    if not acct or not acct.active:
        entry = BankLedgerEntry(
            txn_id=req.txn_id,
            idempotency_key=req.idempotency_key,
            operation="CREDIT",
            vpa=vpa,
            amount_paise=req.amount_paise,
            balance_after_paise=None,
            status="FAILED",
            message="Payee account not found or inactive",
        )
        db.add(entry)
        db.commit()
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="CREDIT",
            message=entry.message,
        )

    if req.simulate_failure or acct.freeze_credit:
        entry = BankLedgerEntry(
            txn_id=req.txn_id,
            idempotency_key=req.idempotency_key,
            operation="CREDIT",
            vpa=vpa,
            amount_paise=req.amount_paise,
            balance_after_paise=acct.balance_paise,
            status="FAILED",
            message="Payee account frozen or credit declined",
        )
        db.add(entry)
        db.commit()
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="CREDIT",
            balance_paise=acct.balance_paise,
            message=entry.message,
        )

    acct.balance_paise += req.amount_paise
    entry = BankLedgerEntry(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        operation="CREDIT",
        vpa=vpa,
        amount_paise=req.amount_paise,
        balance_after_paise=acct.balance_paise,
        status="SUCCESS",
        message="Credited successfully",
    )
    db.add(entry)
    db.commit()

    return BankOperationResponse(
        success=True,
        txn_id=req.txn_id,
        bank_code=BANK_CODE,
        vpa=vpa,
        operation="CREDIT",
        balance_paise=acct.balance_paise,
        message="Credited successfully",
    )


@app.post("/reverse", response_model=BankOperationResponse)
def reverse_debit(
    req: BankReverseRequest,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    vpa = req.vpa.lower()
    existing_ledger = (
        db.query(BankLedgerEntry)
        .filter(
            BankLedgerEntry.idempotency_key == req.idempotency_key,
            BankLedgerEntry.operation == "REVERSE",
        )
        .first()
    )
    if existing_ledger:
        return BankOperationResponse(
            success=existing_ledger.status == "SUCCESS",
            txn_id=existing_ledger.txn_id,
            bank_code=BANK_CODE,
            vpa=existing_ledger.vpa,
            operation="REVERSE",
            balance_paise=existing_ledger.balance_after_paise,
            message=existing_ledger.message,
        )

    prior_debit = (
        db.query(BankLedgerEntry)
        .filter(
            BankLedgerEntry.txn_id == req.txn_id,
            BankLedgerEntry.operation == "DEBIT",
            BankLedgerEntry.status == "SUCCESS",
        )
        .first()
    )
    if not prior_debit:
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="REVERSE",
            message="No successful debit found to reverse",
        )

    stmt = select(BankAccount).where(BankAccount.vpa == vpa).with_for_update()
    acct = db.execute(stmt).scalar_one_or_none()
    if not acct:
        return BankOperationResponse(
            success=False,
            txn_id=req.txn_id,
            bank_code=BANK_CODE,
            vpa=vpa,
            operation="REVERSE",
            message="Account not found for reversal",
        )

    acct.balance_paise += req.amount_paise
    entry = BankLedgerEntry(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        operation="REVERSE",
        vpa=vpa,
        amount_paise=req.amount_paise,
        balance_after_paise=acct.balance_paise,
        status="SUCCESS",
        message=req.reason,
    )
    db.add(entry)
    db.commit()

    return BankOperationResponse(
        success=True,
        txn_id=req.txn_id,
        bank_code=BANK_CODE,
        vpa=vpa,
        operation="REVERSE",
        balance_paise=acct.balance_paise,
        message=req.reason,
    )
