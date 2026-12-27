"""HMAC-signed HTTP client for PSP -> Mock NPCI Switch and PSP -> Mock Banks."""

import json
from typing import Optional
import httpx

from app.config import (
    BANK_A_URL,
    BANK_B_URL,
    HMAC_SECRET_PSP_BANK,
    HMAC_SECRET_PSP_SWITCH,
    SWITCH_URL,
)
from shared.hmac_auth import sign_request_headers
from shared.models import (
    SwitchPayRequest,
    SwitchPayResponse,
    SwitchTxnStatusResponse,
    ValidateAddressRequest,
    ValidateAddressResponse,
)

_async_client: Optional[httpx.AsyncClient] = None


def get_http_client() -> httpx.AsyncClient:
    global _async_client
    if _async_client is None or _async_client.is_closed:
        _async_client = httpx.AsyncClient(
            timeout=30.0,
            limits=httpx.Limits(
                max_connections=100,
                max_keepalive_connections=20,
                keepalive_expiry=2.5,
            ),
        )
    return _async_client


async def close_http_client():
    global _async_client
    if _async_client is not None and not _async_client.is_closed:
        await _async_client.aclose()
        _async_client = None


def _bank_url_for_code(bank_code: str) -> str:
    return BANK_A_URL if bank_code.upper() == "BANKA" else BANK_B_URL


async def switch_validate_address(vpa: str) -> ValidateAddressResponse:
    path = "/validate-address"
    body = json.dumps(ValidateAddressRequest(vpa=vpa).model_dump()).encode("utf-8")
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_SWITCH, "POST", path, body)
    headers["Content-Type"] = "application/json"
    client = get_http_client()
    resp = await client.post(f"{SWITCH_URL}{path}", content=body, headers=headers)
    resp.raise_for_status()
    return ValidateAddressResponse(**resp.json())


async def switch_pay(req: SwitchPayRequest) -> SwitchPayResponse:
    path = "/pay"
    body = json.dumps(req.model_dump()).encode("utf-8")
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_SWITCH, "POST", path, body)
    headers["Content-Type"] = "application/json"
    client = get_http_client()
    resp = await client.post(f"{SWITCH_URL}{path}", content=body, headers=headers)
    resp.raise_for_status()
    return SwitchPayResponse(**resp.json())


async def switch_txn_status(txn_id: str) -> SwitchTxnStatusResponse:
    path = f"/txn/{txn_id}/status"
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_SWITCH, "GET", path, b"")
    client = get_http_client()
    resp = await client.get(f"{SWITCH_URL}{path}", headers=headers)
    resp.raise_for_status()
    return SwitchTxnStatusResponse(**resp.json())


async def bank_get_balance(vpa: str, bank_code: str) -> dict:
    path = f"/accounts/{vpa}/balance"
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_BANK, "GET", path, b"")
    client = get_http_client()
    resp = await client.get(f"{_bank_url_for_code(bank_code)}{path}", headers=headers)
    resp.raise_for_status()
    return resp.json()


async def bank_provision_account(
    vpa: str,
    account_holder_name: str,
    upi_pin: str,
    bank_code: str,
    initial_balance_paise: int = 5000000,
    account_age_days: int = 120,
) -> dict:
    path = "/accounts/provision"
    payload = {
        "vpa": vpa,
        "account_holder_name": account_holder_name,
        "upi_pin": upi_pin,
        "initial_balance_paise": initial_balance_paise,
        "account_age_days": account_age_days,
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_request_headers("psp", HMAC_SECRET_PSP_BANK, "POST", path, body)
    headers["Content-Type"] = "application/json"
    client = get_http_client()
    resp = await client.post(
        f"{_bank_url_for_code(bank_code)}{path}", content=body, headers=headers
    )
    resp.raise_for_status()
    return resp.json()

