"""VPA validation and saved Payees router (ownership-enforced)."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.db import get_db
from app.models import PayeeContact, PayeeReputation, User
from app.switch_client import switch_validate_address

router = APIRouter(prefix="/api/vpa", tags=["vpa"])


class ValidateVPARequest(BaseModel):
    vpa: str = Field(..., min_length=3, max_length=120)


class ValidateVPAResponse(BaseModel):
    valid: bool
    vpa: str
    account_holder_name: Optional[str] = None
    bank_code: Optional[str] = None
    account_number_masked: Optional[str] = None
    account_age_days: int = 0
    ifsc: Optional[str] = None
    scam_reports_count: int = 0
    reason: Optional[str] = None


class PayeeResponse(BaseModel):
    id: int
    payee_vpa: str
    payee_name: str
    bank_code: str
    account_age_days: int
    verified: bool
    scam_reports_count: int = 0


@router.post("/validate", response_model=ValidateVPAResponse)
async def validate_vpa(
    req: ValidateVPARequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    vpa = req.vpa.lower().strip()
    try:
        sw = await switch_validate_address(vpa)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Switch address validation failed: {exc}",
        )

    rep = db.query(PayeeReputation).filter(PayeeReputation.vpa == vpa).first()
    return ValidateVPAResponse(
        valid=sw.valid,
        vpa=sw.vpa,
        account_holder_name=sw.account_holder_name,
        bank_code=sw.bank_code,
        account_number_masked=sw.account_number_masked,
        account_age_days=sw.account_age_days,
        ifsc=sw.ifsc,
        scam_reports_count=rep.scam_reports_count if rep else 0,
        reason=sw.reason,
    )


@router.get("/payees", response_model=List[PayeeResponse])
def list_payees(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    contacts = (
        db.query(PayeeContact)
        .filter(PayeeContact.user_id == current_user.id)
        .order_by(PayeeContact.created_at.desc())
        .all()
    )
    rep_map = {
        r.vpa: r.scam_reports_count
        for r in db.query(PayeeReputation)
        .filter(PayeeReputation.vpa.in_([c.payee_vpa for c in contacts] or [""]))
        .all()
    }
    return [
        PayeeResponse(
            id=c.id,
            payee_vpa=c.payee_vpa,
            payee_name=c.payee_name,
            bank_code=c.bank_code,
            account_age_days=c.account_age_days,
            verified=c.verified,
            scam_reports_count=rep_map.get(c.payee_vpa, 0),
        )
        for c in contacts
    ]


@router.post("/payees", response_model=PayeeResponse)
async def add_payee(
    req: ValidateVPARequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    vpa = req.vpa.lower().strip()
    if vpa == current_user.vpa:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot add your own VPA as a payee",
        )

    sw = await switch_validate_address(vpa)
    if not sw.valid or not sw.account_holder_name or not sw.bank_code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sw.reason or "Invalid or non-existent VPA",
        )

    existing = (
        db.query(PayeeContact)
        .filter(PayeeContact.user_id == current_user.id, PayeeContact.payee_vpa == vpa)
        .first()
    )
    if existing:
        existing.payee_name = sw.account_holder_name
        existing.account_age_days = sw.account_age_days
        db.commit()
        db.refresh(existing)
        contact = existing
    else:
        contact = PayeeContact(
            user_id=current_user.id,
            payee_vpa=vpa,
            payee_name=sw.account_holder_name,
            bank_code=sw.bank_code,
            account_age_days=sw.account_age_days,
            verified=True,
        )
        db.add(contact)
        db.commit()
        db.refresh(contact)

    rep = db.query(PayeeReputation).filter(PayeeReputation.vpa == vpa).first()
    return PayeeResponse(
        id=contact.id,
        payee_vpa=contact.payee_vpa,
        payee_name=contact.payee_name,
        bank_code=contact.bank_code,
        account_age_days=contact.account_age_days,
        verified=contact.verified,
        scam_reports_count=rep.scam_reports_count if rep else 0,
    )


@router.delete("/payees/{payee_id}")
def delete_payee(
    payee_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    contact = db.query(PayeeContact).filter(PayeeContact.id == payee_id).first()
    if not contact:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Payee not found")
    if contact.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your payee contact")
    db.delete(contact)
    db.commit()
    return {"deleted": True, "id": payee_id}

