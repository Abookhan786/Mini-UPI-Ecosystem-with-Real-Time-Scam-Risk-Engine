"""Seed synthetic PSP users, analysts, payee reputation, and sample transactions."""

from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.models import AuditLog, PayeeContact, PayeeReputation, PaymentIntent, User
from shared.security import hash_secret


def seed_psp_data(db: Session):
    """Idempotently seed demo users, analyst account, and scam reputation entries."""
    now = datetime.now(timezone.utc)

    # Seed Analyst
    if not db.query(User).filter(User.username == "analyst").first():
        db.add(
            User(
                username="analyst",
                email="analyst@minipsp.local",
                full_name="Meera Krishnan (Fraud Analyst)",
                phone="+919900000001",
                password_hash=hash_secret("Analyst@123"),
                vpa="analyst@banka",
                bank_code="BANKA",
                role="analyst",
                known_devices=["analyst-workstation-1"],
                avg_tx_amount_paise=100000,
                tx_count=0,
            )
        )

    # Seed Consumer Users matching Bank A & Bank B accounts
    demo_users = [
        ("arjun", "arjun@minipsp.local", "Arjun Mehta", "+919811110001", "Pass@1234", "arjun@banka", "BANKA", ["dev-arjun-1"], 50000, 12),
        ("priya", "priya@minipsp.local", "Priya Nair", "+919811110002", "Pass@1234", "priya@banka", "BANKA", ["dev-priya-1"], 80000, 9),
        ("rohan", "rohan@minipsp.local", "Rohan Kulkarni", "+919811110003", "Pass@1234", "rohan@banka", "BANKA", ["dev-rohan-1"], 120000, 15),
        ("neha", "neha@minipsp.local", "Neha Sharma", "+919811110004", "Pass@1234", "neha@bankb", "BANKB", ["dev-neha-1"], 65000, 10),
        ("vikram", "vikram@minipsp.local", "Vikram Rao", "+919811110005", "Pass@1234", "vikram@bankb", "BANKB", ["dev-vikram-1"], 95000, 8),
    ]

    created_users = {}
    for uname, email, fname, phone, pwd, vpa, bcode, devs, avg_amt, tx_cnt in demo_users:
        u = db.query(User).filter(User.username == uname).first()
        if not u:
            u = User(
                username=uname,
                email=email,
                full_name=fname,
                phone=phone,
                password_hash=hash_secret(pwd),
                vpa=vpa,
                bank_code=bcode,
                role="user",
                known_devices=devs,
                avg_tx_amount_paise=avg_amt,
                tx_count=tx_cnt,
            )
            db.add(u)
            db.flush()
        created_users[uname] = u

    # Seed known scam VPA reputations
    reputations = [
        ("scam.kyc@banka", 3, True, "Reported for fake KYC expiry SMS phishing"),
        ("scam.invest@bankb", 5, True, "Reported for Ponzi/fake stock group scam"),
        ("scam.officer@bankb", 4, True, "Reported for impersonating bank security officer"),
    ]
    for vpa, reports, flagged, notes in reputations:
        if not db.query(PayeeReputation).filter(PayeeReputation.vpa == vpa).first():
            db.add(
                PayeeReputation(
                    vpa=vpa,
                    scam_reports_count=reports,
                    flagged_by_analyst=flagged,
                    notes=notes,
                    last_reported_at=now - timedelta(hours=4),
                )
            )

    # Seed a couple of saved payees and historical successful txns for Arjun so "known payee" works out of the box
    arjun = created_users.get("arjun")
    if arjun and db.query(PayeeContact).filter(PayeeContact.user_id == arjun.id).count() == 0:
        db.add_all(
            [
                PayeeContact(
                    user_id=arjun.id,
                    payee_vpa="chai.corner@banka",
                    payee_name="Chai Corner Express",
                    bank_code="BANKA",
                    account_age_days=600,
                ),
                PayeeContact(
                    user_id=arjun.id,
                    payee_vpa="fresh.mart@bankb",
                    payee_name="Fresh Mart Superstore",
                    bank_code="BANKB",
                    account_age_days=720,
                ),
                PayeeContact(
                    user_id=arjun.id,
                    payee_vpa="neha@bankb",
                    payee_name="Neha Sharma",
                    bank_code="BANKB",
                    account_age_days=380,
                ),
            ]
        )

    if arjun and db.query(PaymentIntent).filter(PaymentIntent.user_id == arjun.id).count() == 0:
        seed_txns = [
            PaymentIntent(
                id="txn_seed_001",
                idempotency_key="seed-idem-001",
                user_id=arjun.id,
                payer_vpa="arjun@banka",
                payee_vpa="chai.corner@banka",
                payee_name="Chai Corner Express",
                payee_bank="BANKA",
                amount_paise=15000,
                note="Morning chai & snacks",
                device_id="dev-arjun-1",
                is_new_device=False,
                on_a_call=False,
                tx_hour=10,
                risk_score=4,
                risk_tier="LOW",
                rules_score=0,
                ml_score=8,
                reason_codes=[],
                signal_snapshot={"is_new_payee": 0, "amount_ratio": 0.3},
                risk_latency_ms=1.4,
                status="SUCCESS",
                switch_rrn="261210100001",
                switch_message="Payment settled successfully",
                analyst_status="NONE",
                created_at=now - timedelta(days=2),
            ),
            PaymentIntent(
                id="txn_seed_002",
                idempotency_key="seed-idem-002",
                user_id=arjun.id,
                payer_vpa="arjun@banka",
                payee_vpa="scam.officer@bankb",
                payee_name="Bank Security Nodal",
                payee_bank="BANKB",
                amount_paise=4500000,
                note="Urgent account verification",
                device_id="dev-arjun-1",
                is_new_device=False,
                on_a_call=True,
                tx_hour=2,
                risk_score=96,
                risk_tier="CRITICAL",
                rules_score=100,
                ml_score=93,
                reason_codes=[
                    "ON_A_CALL",
                    "PAYEE_SCAM_REPORTS",
                    "NEW_PAYEE",
                    "NEWLY_CREATED_PAYEE_ACCOUNT",
                    "EXTREME_AMOUNT_VS_NORM",
                    "ODD_HOUR",
                ],
                signal_snapshot={
                    "is_new_payee": 1,
                    "amount_ratio": 90.0,
                    "payee_account_age_days": 2,
                    "payee_scam_reports": 4,
                    "on_a_call": 1,
                    "is_odd_hour": 1,
                },
                risk_latency_ms=2.1,
                status="BLOCKED",
                analyst_status="PENDING_REVIEW",
                created_at=now - timedelta(hours=3),
            ),
        ]
        db.add_all(seed_txns)
        db.add(
            AuditLog(
                payment_id="txn_seed_002",
                user_id=arjun.id,
                event_type="BLOCKED",
                risk_score=96,
                risk_tier="CRITICAL",
                reason_codes=seed_txns[1].reason_codes,
                actor="risk_engine",
                details={"note": "Seeded critical scam block example"},
            )
        )

    db.commit()

