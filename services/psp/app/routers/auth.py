"""Authentication router: register, login, short-lived JWT refresh, and profile+balance."""

import asyncio
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import (
    create_access_token,
    create_refresh_token,
    decode_token,
    get_current_user,
)
from app.config import (
    ACCESS_TOKEN_TTL_SECONDS,
    LOGIN_RATE_LIMIT_PER_MIN,
    REGISTER_RATE_LIMIT_PER_MIN,
)
from app.db import get_db
from app.models import User
from app.rate_limit import rate_limit_ip
from app.switch_client import bank_get_balance, bank_provision_account
from shared.security import hash_secret, verify_secret

router = APIRouter(prefix="/api/auth", tags=["auth"])


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=40)
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=150)
    phone: str = Field(default="+919800000000")
    password: str = Field(..., min_length=6, max_length=128)
    bank_code: str = Field(default="BANKA", pattern="^(BANKA|BANKB)$")
    upi_pin: str = Field(..., pattern="^\\d{4,6}$")
    device_id: str = Field(default="web-device-1")
    initial_balance_paise: int = Field(default=5000000, ge=0, le=100000000)


class LoginRequest(BaseModel):
    username: str
    password: str
    device_id: Optional[str] = None


class RefreshRequest(BaseModel):
    refresh_token: str


class UserSummary(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    vpa: str
    bank_code: str
    role: str
    avg_tx_amount_paise: int
    known_devices: list[str]
    balance_paise: Optional[int] = None


class AuthResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = ACCESS_TOKEN_TTL_SECONDS
    user: UserSummary


@router.post(
    "/register",
    response_model=AuthResponse,
    dependencies=[Depends(rate_limit_ip("register", max_requests=REGISTER_RATE_LIMIT_PER_MIN, window_seconds=60))],
)
async def register(req: RegisterRequest, db: Session = Depends(get_db)):
    uname = req.username.lower().strip()
    if not re.match(r"^[a-z0-9._-]+$", uname):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username must be alphanumeric with . _ - only",
        )

    if db.query(User).filter((User.username == uname) | (User.email == req.email.lower())).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered",
        )

    suffix = "banka" if req.bank_code == "BANKA" else "bankb"
    vpa = f"{uname}@{suffix}"
    if db.query(User).filter(User.vpa == vpa).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="VPA already taken")

    # Provision real account on Mock Bank A or B
    try:
        bank_resp = await bank_provision_account(
            vpa=vpa,
            account_holder_name=req.full_name,
            upi_pin=req.upi_pin,
            bank_code=req.bank_code,
            initial_balance_paise=req.initial_balance_paise,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to provision bank account: {exc}",
        )

    pwd_hash = await asyncio.to_thread(hash_secret, req.password)
    user = User(
        username=uname,
        email=req.email.lower().strip(),
        full_name=req.full_name.strip(),
        phone=req.phone.strip(),
        password_hash=pwd_hash,
        vpa=vpa,
        bank_code=req.bank_code,
        role="user",
        known_devices=[req.device_id],
        avg_tx_amount_paise=50000,
        tx_count=0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    return AuthResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        user=UserSummary(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            vpa=user.vpa,
            bank_code=user.bank_code,
            role=user.role,
            avg_tx_amount_paise=user.avg_tx_amount_paise,
            known_devices=user.known_devices or [],
            balance_paise=bank_resp.get("balance_paise"),
        ),
    )


@router.post(
    "/login",
    response_model=AuthResponse,
    dependencies=[Depends(rate_limit_ip("login", max_requests=LOGIN_RATE_LIMIT_PER_MIN, window_seconds=60))],
)
async def login(req: LoginRequest, db: Session = Depends(get_db)):
    ident = req.username.lower().strip()
    user = db.query(User).filter((User.username == ident) | (User.email == ident)).first()
    pwd_ok = await asyncio.to_thread(verify_secret, user.password_hash, req.password) if user else False
    if not user or not pwd_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    balance = None
    try:
        bal_data = await bank_get_balance(user.vpa, user.bank_code)
        balance = bal_data.get("balance_paise")
    except Exception:
        balance = None

    return AuthResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        user=UserSummary(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            vpa=user.vpa,
            bank_code=user.bank_code,
            role=user.role,
            avg_tx_amount_paise=user.avg_tx_amount_paise,
            known_devices=user.known_devices or [],
            balance_paise=balance,
        ),
    )


@router.post("/refresh", response_model=AuthResponse)
def refresh_tokens(req: RefreshRequest, db: Session = Depends(get_db)):
    payload = decode_token(req.refresh_token, expected_type="refresh")
    user = db.query(User).filter(User.id == int(payload["sub"])).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return AuthResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        user=UserSummary(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            vpa=user.vpa,
            bank_code=user.bank_code,
            role=user.role,
            avg_tx_amount_paise=user.avg_tx_amount_paise,
            known_devices=user.known_devices or [],
        ),
    )


@router.get("/me", response_model=UserSummary)
async def get_me(current_user: User = Depends(get_current_user)):
    balance = None
    try:
        bal_data = await bank_get_balance(current_user.vpa, current_user.bank_code)
        balance = bal_data.get("balance_paise")
    except Exception:
        balance = None

    return UserSummary(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        full_name=current_user.full_name,
        vpa=current_user.vpa,
        bank_code=current_user.bank_code,
        role=current_user.role,
        avg_tx_amount_paise=current_user.avg_tx_amount_paise,
        known_devices=current_user.known_devices or [],
        balance_paise=balance,
    )
