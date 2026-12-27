"""Shared Pydantic schemas for Switch <-> Bank and PSP <-> Switch contracts."""

from typing import Optional
from pydantic import BaseModel, Field


class ValidateAddressRequest(BaseModel):
    vpa: str = Field(..., min_length=3, max_length=100)


class ValidateAddressResponse(BaseModel):
    valid: bool
    vpa: str
    account_holder_name: Optional[str] = None
    bank_code: Optional[str] = None
    account_number_masked: Optional[str] = None
    account_age_days: int = 0
    ifsc: Optional[str] = None
    reason: Optional[str] = None


class SwitchPayRequest(BaseModel):
    txn_id: str
    idempotency_key: str
    payer_vpa: str
    payee_vpa: str
    amount_paise: int = Field(..., gt=0)
    upi_pin: str = Field(..., min_length=4, max_length=6)
    note: Optional[str] = None
    simulate_credit_failure: bool = False


class SwitchPayResponse(BaseModel):
    txn_id: str
    status: str  # SUCCESS, FAILED, REVERSED
    rrn: str
    payer_bank: str
    payee_bank: str
    message: str
    reversed: bool = False
    created_at: str


class SwitchTxnStatusResponse(BaseModel):
    txn_id: str
    idempotency_key: str
    status: str
    rrn: str
    payer_vpa: str
    payee_vpa: str
    amount_paise: int
    payer_bank: str
    payee_bank: str
    failure_reason: Optional[str] = None
    reversed: bool = False
    created_at: str
    updated_at: str


class BankAccountLookupResponse(BaseModel):
    found: bool
    vpa: str
    account_holder_name: Optional[str] = None
    account_number_masked: Optional[str] = None
    account_age_days: int = 0
    bank_code: str
    ifsc: str
    active: bool = True


class BankDebitRequest(BaseModel):
    txn_id: str
    idempotency_key: str
    vpa: str
    amount_paise: int = Field(..., gt=0)
    upi_pin: str = Field(..., min_length=4, max_length=6)


class BankCreditRequest(BaseModel):
    txn_id: str
    idempotency_key: str
    vpa: str
    amount_paise: int = Field(..., gt=0)
    simulate_failure: bool = False


class BankReverseRequest(BaseModel):
    txn_id: str
    idempotency_key: str
    vpa: str
    amount_paise: int = Field(..., gt=0)
    reason: str = "Switch reversal due to credit failure"


class BankOperationResponse(BaseModel):
    success: bool
    txn_id: str
    bank_code: str
    vpa: str
    operation: str  # DEBIT, CREDIT, REVERSE
    balance_paise: Optional[int] = None
    message: str

