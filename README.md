# Mini UPI Ecosystem with Real-Time Scam Risk Engine (MVP)

A synthetic, containerized mini UPI ecosystem (**React UPI App**, **FastAPI PSP + Real-Time Risk Engine**, **Mock NPCI Switch**, **Mock Bank A & Bank B**, **React Analyst Dashboard**, **PostgreSQL**, and **Redis**) designed to mimic real UPI payment flows and intercept social-engineering scams before funds reach the switch.

## Architecture & Components

| Component | Stack | Port | Purpose |
|---|---|---|---|
| **UPI App** | React + Vite + Nginx | `3000` | Register/Login, Add & Verify Payees by VPA, Pay flow, Warning & Cooling-Off screens, History & Status |
| **Analyst Dashboard** | React + Vite + Nginx | `3001` | Flagged payment review queue, Phase 1 vs Phase 2 metrics, Audit logs & Payee reputation |
| **PSP Backend + Risk Engine** | FastAPI + XGBoost | `8000` | JWT Auth (Argon2), VPA handling, Idempotent payments, <100ms Real-Time Scam Risk Engine, Audit logs |
| **Mock Bank A** | FastAPI | `8001` | `@banka` accounts, Argon2 UPI PIN verification, atomic debit/credit/reverse ledger |
| **Mock Bank B** | FastAPI | `8002` | `@bankb` accounts, Argon2 UPI PIN verification, atomic debit/credit/reverse ledger |
| **Mock NPCI Switch** | FastAPI | `8003` | `POST /validate-address`, `POST /pay`, `GET /txn/{id}/status`, auto-reversal on credit failure |
| **PostgreSQL & Redis** | Postgres 16 / Redis 7 | `5432` / `6379` | Isolated DBs (`psp_db`, `switch_db`, `bank_a_db`, `bank_b_db`), velocity counters, rate limits, nonce replay cache |

## Quick Start

1. Build and start all services:
   ```bash
   docker compose up -d --build
   ```
2. Open the UIs:
   - **UPI Consumer App**: http://localhost:3000  
     Demo user: `arjun` / `Pass@1234` (UPI PIN: `1234`) or `neha` / `Pass@1234` (UPI PIN: `1234`)
   - **Analyst Dashboard**: http://localhost:3001  
     Demo analyst: `analyst` / `Analyst@123`
3. Run the **10k+ Transfer Scam Simulator** (normal users + fake bank-official call, fake investment, and KYC expiry scams):
   ```bash
   docker compose --profile sim run --rm simulator
   ```
   Metrics are printed to stdout and persisted so you can inspect Phase 1 (Weighted Rules) vs Phase 2 (XGBoost) precision, recall, false-positive rate, and friction share in the **Analyst Dashboard**.

## Security & Flow Highlights

- **Service-to-Service HMAC-SHA256**: Every PSP ↔ Switch and Switch ↔ Bank call is signed (`X-Service-Id`, `X-Timestamp`, `X-Nonce`, `X-Signature`) with timestamp skew & Redis nonce replay checks.
- **Reversal on Failure**: If payer bank debit succeeds and payee bank credit fails, the Switch automatically issues a signed `/reverse` refund to the payer bank.
- **Argon2 & Short-lived Tokens**: Passwords and UPI PINs use Argon2id (`argon2-cffi`); access tokens expire in 15 minutes with refresh token support.
- **Idempotency & Ownership**: `Idempotency-Key` enforced across PSP, Switch, and Bank ledgers; strict user ownership and analyst RBAC enforced on all endpoints.

