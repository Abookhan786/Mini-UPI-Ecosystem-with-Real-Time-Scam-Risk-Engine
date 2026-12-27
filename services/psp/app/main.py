"""PSP Backend FastAPI entry point."""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.db import Base, SessionLocal, engine
from app.risk.ml import get_booster
from app.routers import analyst, auth, payments, vpa
from app.seed import seed_psp_data
from app.switch_client import close_http_client


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_psp_data(db)
    finally:
        db.close()
    # Warm up XGBoost model so first risk evaluation is <5ms
    get_booster()
    yield
    await close_http_client()


app = FastAPI(title="Mini UPI PSP & Scam Risk Engine", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(vpa.router)
app.include_router(payments.router)
app.include_router(analyst.router)


@app.get("/health")
def health():
    return {"status": "ok", "service": "psp"}

