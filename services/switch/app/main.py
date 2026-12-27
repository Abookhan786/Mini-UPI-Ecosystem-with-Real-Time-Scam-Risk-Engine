"""Mock NPCI Switch FastAPI application."""

import json
import os
import random
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Dict, Tuple

import httpx
import redis
from fastapi import Depends, FastAPI, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import Base, engine, get_db
from app.models import SwitchTransaction
from shared.hmac_auth import ReplayGuard, sign_request_headers, verify_hmac_request
from shared.models import (
    BankAccountLookupResponse,
    BankCreditRequest,
    BankDebitRequest,
    BankOperationResponse,
    BankReverseRequest,
    SwitchPayRequest,
    SwitchPayResponse,
    SwitchTxnStatusResponse,
    ValidateAddressRequest,
    ValidateAddressResponse,
)

HMAC_SECRET_PSP_SWITCH = os.getenv("HMAC_SECRET_PSP_SWITCH", "hmac-psp-switch-secret-9f8e7d6c5b4a")
HMAC_SECRET_SWITCH_BANK_A = os.getenv("HMAC_SECRET_SWITCH_BANK_A", "hmac-switch-banka-secret-1a2b3c4d5e6f")
HMAC_SECRET_SWITCH_BANK_B = os.getenv("HMAC_SECRET_SWITCH_BANK_B", "hmac-switch-bankb-secret-6f5e4d3c2b1a")
HMAC_MAX_SKEW_SECONDS = int(os.getenv("HMAC_MAX_SKEW_SECONDS", "60"))

BANK_A_URL = os.getenv("BANK_A_URL", "http://bank-a:8000")
BANK_B_URL = os.getenv("BANK_B_URL", "http://bank-b:8000")
REDIS_URL = os.getenv("REDIS_URL", "")

_redis_client = None
if REDIS_URL:
    try:
        _redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    except Exception:
        _redis_client = None

replay_guard = ReplayGuard(redis_client=_redis_client, ttl_seconds=HMAC_MAX_SKEW_SECONDS * 2)

ALLOWED_CALLERS = {
    "psp": HMAC_SECRET_PSP_SWITCH,
}

BANK_ROUTES: Dict[str, Tuple[str, str, str]] = {
    "banka": ("BANKA", BANK_A_URL, HMAC_SECRET_SWITCH_BANK_A),
    "bankb": ("BANKB", BANK_B_URL, HMAC_SECRET_SWITCH_BANK_B),
}

http_client: httpx.AsyncClient | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global http_client
    Base.metadata.create_all(bind=engine)
    http_client = httpx.AsyncClient(
        timeout=30.0,
        limits=httpx.Limits(
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=2.5,
        ),
    )
    yield
    if http_client:
        await http_client.aclose()


app = FastAPI(title="Mock NPCI UPI Switch", lifespan=lifespan)


async def require_hmac(request: Request) -> str:
    body = await request.body()
    return verify_hmac_request(
        request=request,
        body=body,
        allowed_secrets=ALLOWED_CALLERS,
        replay_guard=replay_guard,
        max_skew_seconds=HMAC_MAX_SKEW_SECONDS,
    )


def resolve_bank(vpa: str) -> Tuple[str, str, str] | None:
    if "@" not in vpa:
        return None
    handle = vpa.lower().split("@", 1)[1].strip()
    return BANK_ROUTES.get(handle)


def _generate_rrn() -> str:
    return f"{uuid.uuid4().int % 10**12:012d}"


async def _signed_bank_get(bank_url: str, secret: str, path: str, params: dict) -> httpx.Response:
    headers = sign_request_headers("switch", secret, "GET", path, b"")
    assert http_client is not None
    return await http_client.get(f"{bank_url}{path}", params=params, headers=headers)


async def _signed_bank_post(bank_url: str, secret: str, path: str, payload: dict) -> httpx.Response:
    body = json.dumps(payload).encode("utf-8")
    headers = sign_request_headers("switch", secret, "POST", path, body)
    headers["Content-Type"] = "application/json"
    assert http_client is not None
    return await http_client.post(f"{bank_url}{path}", content=body, headers=headers)


@app.get("/health")
def health():
    return {"status": "ok", "service": "npci-switch"}


@app.post("/validate-address", response_model=ValidateAddressResponse)
async def validate_address(
    req: ValidateAddressRequest,
    _caller: str = Depends(require_hmac),
):
    vpa = req.vpa.lower().strip()
    route = resolve_bank(vpa)
    if not route:
        return ValidateAddressResponse(valid=False, vpa=vpa, reason="Unsupported VPA handle")

    bank_code, bank_url, secret = route
    try:
        resp = await _signed_bank_get(bank_url, secret, "/accounts/lookup", {"vpa": vpa})
        resp.raise_for_status()
        data = BankAccountLookupResponse(**resp.json())
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Bank lookup failed for {bank_code}: {exc}",
        )

    if not data.found or not data.active:
        return ValidateAddressResponse(
            valid=False,
            vpa=vpa,
            bank_code=data.bank_code,
            ifsc=data.ifsc,
            reason="VPA does not exist or account is inactive",
        )

    return ValidateAddressResponse(
        valid=True,
        vpa=data.vpa,
        account_holder_name=data.account_holder_name,
        bank_code=data.bank_code,
        account_number_masked=data.account_number_masked,
        account_age_days=data.account_age_days,
        ifsc=data.ifsc,
    )


@app.post("/pay", response_model=SwitchPayResponse)
async def process_pay(
    req: SwitchPayRequest,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    # Idempotency check: prevent duplicate debits on retries
    existing = (
        db.query(SwitchTransaction)
        .filter(SwitchTransaction.idempotency_key == req.idempotency_key)
        .first()
    )
    if existing:
        return SwitchPayResponse(
            txn_id=existing.txn_id,
            status=existing.status,
            rrn=existing.rrn,
            payer_bank=existing.payer_bank,
            payee_bank=existing.payee_bank,
            message=existing.message,
            reversed=existing.reversed,
            created_at=existing.created_at.isoformat(),
        )

    payer_route = resolve_bank(req.payer_vpa)
    payee_route = resolve_bank(req.payee_vpa)
    if not payer_route or not payee_route:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid payer or payee VPA handle",
        )

    payer_bank_code, payer_bank_url, payer_secret = payer_route
    payee_bank_code, payee_bank_url, payee_secret = payee_route

    rrn = _generate_rrn()
    # Ensure unique RRN
    while db.query(SwitchTransaction).filter(SwitchTransaction.rrn == rrn).first():
        rrn = _generate_rrn()

    txn = SwitchTransaction(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        rrn=rrn,
        payer_vpa=req.payer_vpa.lower(),
        payee_vpa=req.payee_vpa.lower(),
        amount_paise=req.amount_paise,
        payer_bank=payer_bank_code,
        payee_bank=payee_bank_code,
        status="INITIATED",
        message="Routing debit to payer bank",
        reversed=False,
    )
    db.add(txn)
    db.commit()
    db.refresh(txn)

    # Step 1: Debit payer bank
    debit_payload = BankDebitRequest(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        vpa=req.payer_vpa.lower(),
        amount_paise=req.amount_paise,
        upi_pin=req.upi_pin,
    ).model_dump()

    try:
        debit_resp = await _signed_bank_post(payer_bank_url, payer_secret, "/debit", debit_payload)
        debit_resp.raise_for_status()
        debit_result = BankOperationResponse(**debit_resp.json())
    except Exception as exc:
        txn.status = "FAILED"
        txn.failure_reason = f"Payer bank debit error: {exc}"
        txn.message = txn.failure_reason
        db.commit()
        return SwitchPayResponse(
            txn_id=txn.txn_id,
            status=txn.status,
            rrn=txn.rrn,
            payer_bank=txn.payer_bank,
            payee_bank=txn.payee_bank,
            message=txn.message,
            reversed=False,
            created_at=txn.created_at.isoformat(),
        )

    if not debit_result.success:
        txn.status = "FAILED"
        txn.failure_reason = debit_result.message
        txn.message = debit_result.message
        db.commit()
        return SwitchPayResponse(
            txn_id=txn.txn_id,
            status=txn.status,
            rrn=txn.rrn,
            payer_bank=txn.payer_bank,
            payee_bank=txn.payee_bank,
            message=txn.message,
            reversed=False,
            created_at=txn.created_at.isoformat(),
        )

    # Step 2: Credit payee bank
    credit_payload = BankCreditRequest(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        vpa=req.payee_vpa.lower(),
        amount_paise=req.amount_paise,
        simulate_failure=req.simulate_credit_failure,
    ).model_dump()

    credit_ok = False
    credit_err_msg = ""
    try:
        credit_resp = await _signed_bank_post(payee_bank_url, payee_secret, "/credit", credit_payload)
        credit_resp.raise_for_status()
        credit_result = BankOperationResponse(**credit_resp.json())
        credit_ok = credit_result.success
        credit_err_msg = credit_result.message
    except Exception as exc:
        credit_ok = False
        credit_err_msg = f"Payee bank credit unreachable/error: {exc}"

    if credit_ok:
        txn.status = "SUCCESS"
        txn.message = "Payment settled successfully"
        db.commit()
        return SwitchPayResponse(
            txn_id=txn.txn_id,
            status=txn.status,
            rrn=txn.rrn,
            payer_bank=txn.payer_bank,
            payee_bank=txn.payee_bank,
            message=txn.message,
            reversed=False,
            created_at=txn.created_at.isoformat(),
        )

    # Step 3: Automatic Reversal on credit failure so debit without credit gets refunded
    reverse_payload = BankReverseRequest(
        txn_id=req.txn_id,
        idempotency_key=req.idempotency_key,
        vpa=req.payer_vpa.lower(),
        amount_paise=req.amount_paise,
        reason=f"Auto-reversal: {credit_err_msg}",
    ).model_dump()

    reversed_ok = False
    try:
        rev_resp = await _signed_bank_post(payer_bank_url, payer_secret, "/reverse", reverse_payload)
        rev_resp.raise_for_status()
        rev_result = BankOperationResponse(**rev_resp.json())
        reversed_ok = rev_result.success
    except Exception as exc:
        credit_err_msg = f"{credit_err_msg}; Reversal call failed: {exc}"

    txn.status = "REVERSED" if reversed_ok else "FAILED"
    txn.reversed = reversed_ok
    txn.failure_reason = credit_err_msg
    txn.message = (
        f"Credit failed ({credit_err_msg}); amount refunded to payer"
        if reversed_ok
        else f"Credit failed ({credit_err_msg}); reversal pending"
    )
    db.commit()

    return SwitchPayResponse(
        txn_id=txn.txn_id,
        status=txn.status,
        rrn=txn.rrn,
        payer_bank=txn.payer_bank,
        payee_bank=txn.payee_bank,
        message=txn.message,
        reversed=txn.reversed,
        created_at=txn.created_at.isoformat(),
    )


@app.get("/txn/{txn_id}/status", response_model=SwitchTxnStatusResponse)
def get_txn_status(
    txn_id: str,
    _caller: str = Depends(require_hmac),
    db: Session = Depends(get_db),
):
    txn = db.query(SwitchTransaction).filter(SwitchTransaction.txn_id == txn_id).first()
    if not txn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transaction not found")
    return SwitchTxnStatusResponse(
        txn_id=txn.txn_id,
        idempotency_key=txn.idempotency_key,
        status=txn.status,
        rrn=txn.rrn,
        payer_vpa=txn.payer_vpa,
        payee_vpa=txn.payee_vpa,
        amount_paise=txn.amount_paise,
        payer_bank=txn.payer_bank,
        payee_bank=txn.payee_bank,
        failure_reason=txn.failure_reason,
        reversed=txn.reversed,
        created_at=txn.created_at.isoformat(),
        updated_at=txn.updated_at.isoformat(),
    )
