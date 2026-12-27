"""Standalone trainer script to build/refresh the Phase 2 XGBoost scam model."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PSP_APP = ROOT / "services" / "psp"
sys.path.insert(0, str(PSP_APP))

from app.risk.ml import MODEL_PATH, train_and_save_model  # noqa: E402


def main():
    booster = train_and_save_model(MODEL_PATH)
    print(f"Trained and saved XGBoost model to {MODEL_PATH} (trees={booster.num_boosted_rounds()})")


if __name__ == "__main__":
    main()

