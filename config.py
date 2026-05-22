"""
Central configuration for Vanguard.

All tuneable constants live here so there are no magic numbers scattered
through the codebase. Changing a threshold means changing one line, not
hunting through five files.
"""

from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).parent
DATA_RAW_DIR = PROJECT_ROOT / "data" / "raw"
DATA_PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
DEFAULT_LOG_FILE = DATA_RAW_DIR / "logs.json"
DEFAULT_DB_FILE = DATA_PROCESSED_DIR / "vanguard.duckdb"

# ── Generator defaults ─────────────────────────────────────────────────────
GEN_DEFAULT_DAYS = 30
GEN_DEFAULT_USERS = 20
GEN_RANDOM_SEED = 42  # fixed seed → reproducible output for demos

# Normal user business hours: 8 AM – 6 PM Monday–Friday
BUSINESS_HOUR_START = 8
BUSINESS_HOUR_END = 18
BUSINESS_DAYS = {0, 1, 2, 3, 4}  # Mon=0 … Fri=4

# IP ranges for simulated corporate users (RFC 1918 private ranges).
# Must be 3-octet prefixes so appending .1–.254 produces valid IPv4 addresses.
CORP_IP_PREFIXES = ["10.0.1.", "10.1.0.", "192.168.1.", "172.16.0."]
# External IPs for VPN/remote workers (TEST-NET ranges per RFC 5737)
REMOTE_IP_PREFIXES = ["203.0.113.", "198.51.100.", "192.0.2."]

# ── Ingestion ──────────────────────────────────────────────────────────────
# Timestamps more than this many seconds in the future are considered corrupt
MAX_FUTURE_SECONDS = 60

# ── Detection: Z-score ─────────────────────────────────────────────────────
# Number of standard deviations beyond which we flag an anomaly.
# 2.5 → ~98.8% of a normal distribution falls within this range.
# Lower = more sensitive (more false positives); higher = less sensitive (more misses).
ZSCORE_THRESHOLD_LOW = 2.0
ZSCORE_THRESHOLD_MED = 2.5
ZSCORE_THRESHOLD_HIGH = 3.5
ZSCORE_BASELINE_DAYS = 14   # rolling window for mean/std calculation
ZSCORE_MIN_HISTORY_DAYS = 3  # skip users with less history than this

# ── Detection: Isolation Forest ────────────────────────────────────────────
# Contamination = assumed fraction of anomalous records in training data.
# 0.05 means "I think 5% of my data is anomalous."
# Tune upward if false-positive rate is too high; downward if misses increase.
IFOREST_CONTAMINATION = 0.05
IFOREST_TRAIN_DAYS = 21  # train on first N days
IFOREST_N_ESTIMATORS = 100
IFOREST_RANDOM_STATE = 42

# ── Reporting ─────────────────────────────────────────────────────────────
SEVERITY_LABELS = {
    "LOW": "🟡 LOW",
    "MED": "🟠 MED",
    "HIGH": "🔴 HIGH",
}
