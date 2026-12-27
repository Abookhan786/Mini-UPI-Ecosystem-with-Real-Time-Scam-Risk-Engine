"""PSP Backend configuration."""

import os


DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://upi_admin:upi_secret_pass@localhost:5432/psp_db",
)
REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")

JWT_SECRET = os.getenv("JWT_SECRET", "dev-jwt-secret-change-in-production-32chars")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("ACCESS_TOKEN_TTL_SECONDS", "900"))
REFRESH_TOKEN_TTL_SECONDS = int(os.getenv("REFRESH_TOKEN_TTL_SECONDS", "86400"))

SWITCH_URL = os.getenv("SWITCH_URL", "http://switch:8000")
BANK_A_URL = os.getenv("BANK_A_URL", "http://bank-a:8000")
BANK_B_URL = os.getenv("BANK_B_URL", "http://bank-b:8000")

HMAC_SECRET_PSP_SWITCH = os.getenv(
    "HMAC_SECRET_PSP_SWITCH", "hmac-psp-switch-secret-9f8e7d6c5b4a"
)
HMAC_SECRET_PSP_BANK = os.getenv(
    "HMAC_SECRET_PSP_BANK", "hmac-psp-bank-secret-7a8b9c0d1e2f"
)

COOLING_OFF_SECONDS = int(os.getenv("COOLING_OFF_SECONDS", "15"))
RISK_ENGINE_MODE = os.getenv("RISK_ENGINE_MODE", "hybrid")  # rules, xgboost, hybrid

LOGIN_RATE_LIMIT_PER_MIN = int(os.getenv("LOGIN_RATE_LIMIT_PER_MIN", "30"))
REGISTER_RATE_LIMIT_PER_MIN = int(os.getenv("REGISTER_RATE_LIMIT_PER_MIN", "30"))
PAY_RATE_LIMIT_PER_MIN = int(os.getenv("PAY_RATE_LIMIT_PER_MIN", "120"))
