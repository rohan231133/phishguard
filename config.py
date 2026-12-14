"""Configuration settings for the PhishGuard application."""

from pathlib import Path

# Root directory of the PhishGuard project
BASE_DIR = Path(__file__).resolve().parent

# SQLite database file location (created in Phase 8)
DATABASE_PATH = BASE_DIR / "phishguard.db"

# Safety limit to prevent unusually huge URL inputs from slowing down the parser
MAX_URL_LENGTH = 2048

# Risk classification thresholds (0-100 scale, used in Phase 5)
RISK_THRESHOLDS = {
    "low_max": 29,     # 0-29   -> Low Risk
    "medium_max": 59,  # 30-59  -> Medium Risk
    # 60-100            -> High Risk
}
