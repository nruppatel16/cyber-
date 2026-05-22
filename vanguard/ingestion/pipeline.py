"""
Ingestion pipeline: raw JSON → normalised → DuckDB.

The pipeline's job is to make messy, inconsistent raw logs safe for
downstream analysis. Every normalisation step has a specific reason:
  - Timestamps → UTC: prevents false positives from timezone confusion
  - IP validation: drops garbage that would break geo-lookup
  - user_id normalisation: prevents "JSmith" and "jsmith" being treated as
    two different users
  - Derived fields: lets detectors query hour_of_day directly instead of
    recomputing it every time

The pipeline is idempotent: running it twice on the same input is safe.
"""

import json
import ipaddress
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Optional

from vanguard.ingestion.schema import (
    NormalizedAuthLog,
    IngestionStats,
)
from vanguard.storage.db import VanguardDB
from config import (
    DEFAULT_LOG_FILE,
    DEFAULT_DB_FILE,
    MAX_FUTURE_SECONDS,
    BUSINESS_HOUR_START,
    BUSINESS_HOUR_END,
    BUSINESS_DAYS,
)

# ── Static IP-to-country mapping ───────────────────────────────────────────
# A real deployment would use MaxMind GeoLite2 or ip2location CSV.
# For Phase 1, we use a small hand-crafted map of the IP prefixes we generate.
# This avoids an API dependency (API = rate limits, downtime, costs, auth keys).
# A portfolio project that requires an API key to run is a liability.
IP_COUNTRY_MAP = {
    "10.": "CA",           # RFC 1918 — corporate (any 10.x.x.x = Canada for this project)
    "192.168.": "CA",      # RFC 1918 — corporate LAN
    "172.16.": "CA",       # RFC 1918 — corporate
    "203.0.113.": "US",    # TEST-NET-3 (RFC 5737) — used as US remote worker
    "198.51.100.": "FR",   # TEST-NET-2 (RFC 5737) — used as France (attack scenario B)
    "192.0.2.": "GB",      # TEST-NET-1 (RFC 5737) — used as UK remote
    "185.220.": "RU",      # Tor exit node range (attack scenario A — brute force)
    "142.150.": "CA",      # Rogers Communications — Toronto (attack scenario C)
    "80.12.": "FR",        # Orange S.A. — Paris (attack scenario C)
}


def ip_to_country(ip: str) -> str:
    """
    Map an IP address to a 2-letter country code using a static prefix table.

    Why static instead of an API? APIs add latency, require keys, can go down,
    and cost money at scale. A static dataset processes millions of records
    in milliseconds with no network dependency.
    """
    for prefix, country in IP_COUNTRY_MAP.items():
        if ip.startswith(prefix):
            return country
    return "UNKNOWN"


def validate_ip(ip_str: str) -> Optional[str]:
    """
    Return the IP string if valid, None if malformed.

    Uses stdlib ipaddress module — no third-party library needed.
    We drop entries with malformed IPs rather than guessing: garbage in,
    garbage out is worse than a small drop rate.
    """
    try:
        ipaddress.ip_address(ip_str)
        return ip_str
    except ValueError:
        return None


def parse_timestamp_utc(ts_str: str) -> Optional[datetime]:
    """
    Parse an ISO 8601 timestamp string and ensure it's UTC.

    Why this matters: logs from different services arrive with different
    timezone offsets. A login that looks like it happened at 11pm local time
    might be 4am UTC — which is off-hours. Mixing timezones causes false
    positives and misses. We normalise everything to UTC at ingestion time.

    Returns None if the timestamp is unparseable or in the future.
    """
    try:
        # Python 3.11+ supports Z suffix; earlier versions don't.
        # fromisoformat handles ±HH:MM offsets since 3.7.
        ts_str_clean = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts_str_clean)

        # If no timezone info, assume UTC (common in AWS logs)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)

        # Reject timestamps more than MAX_FUTURE_SECONDS in the future.
        # Future timestamps indicate a clock sync issue or log corruption.
        now_utc = datetime.now(timezone.utc)
        if dt > now_utc + timedelta(seconds=MAX_FUTURE_SECONDS):
            return None

        return dt

    except (ValueError, TypeError):
        return None


def is_business_hours(dt: datetime) -> bool:
    """
    Return True if dt falls within business hours (8am–6pm Mon–Fri UTC).

    All times are compared in UTC. If logs were generated in local time
    and not normalised, this would be wrong — that's why UTC normalisation
    is non-negotiable.
    """
    return dt.weekday() in BUSINESS_DAYS and BUSINESS_HOUR_START <= dt.hour < BUSINESS_HOUR_END


def normalize_record(raw: dict, stats: IngestionStats) -> Optional[NormalizedAuthLog]:
    """
    Convert one raw log dict into a NormalizedAuthLog.

    Returns None if the record is invalid (caller increments drop counter).
    Each validation failure is logged to IngestionStats with a specific reason.
    """
    # ── Validate IP ────────────────────────────────────────────────────────
    raw_ip = raw.get("source_ip", "")
    valid_ip = validate_ip(raw_ip)
    if valid_ip is None:
        stats.add_drop("malformed_ip")
        return None

    # ── Parse and normalise timestamp ──────────────────────────────────────
    raw_ts = raw.get("timestamp", "")
    ts_utc = parse_timestamp_utc(raw_ts)
    if ts_utc is None:
        stats.add_drop("invalid_or_future_timestamp")
        return None

    # ── Normalise user_id: lowercase + strip whitespace ───────────────────
    user_id = raw.get("user_id", "").lower().strip()
    if not user_id:
        stats.add_drop("missing_user_id")
        return None

    # ── session_id is required for dedup ──────────────────────────────────
    session_id = raw.get("session_id", "").strip()
    if not session_id:
        stats.add_drop("missing_session_id")
        return None

    # ── Derive geo and time fields ─────────────────────────────────────────
    country = ip_to_country(valid_ip)
    hour = ts_utc.hour
    dow = ts_utc.weekday()
    biz_hours = is_business_hours(ts_utc)

    return NormalizedAuthLog(
        session_id=session_id,
        user_id=user_id,
        source_ip=valid_ip,
        country=country,
        timestamp_utc=ts_utc,
        event_type=raw.get("event_type", "UNKNOWN"),
        resource=raw.get("resource", ""),
        success=bool(raw.get("success", False)),
        user_agent=raw.get("user_agent", ""),
        hour_of_day=hour,
        day_of_week=dow,
        is_business_hours=biz_hours,
    )


def run_pipeline(
    input_path: Path = DEFAULT_LOG_FILE,
    db_path: Path = DEFAULT_DB_FILE,
) -> IngestionStats:
    """
    Full ingestion pipeline: read raw JSON → normalise → store in DuckDB.

    Returns an IngestionStats object the CLI can use to print a summary.
    """
    print(f"\n📥 Starting ingestion from {input_path}...")

    stats = IngestionStats()

    # ── Load raw logs ──────────────────────────────────────────────────────
    try:
        with open(input_path, "r") as f:
            raw_logs: list = json.load(f)
    except FileNotFoundError:
        print(f"  ❌ File not found: {input_path}")
        print("     Run: python cli.py generate --days 30 --inject-attacks")
        raise
    except json.JSONDecodeError as e:
        print(f"  ❌ Invalid JSON in {input_path}: {e}")
        raise

    stats.records_processed = len(raw_logs)
    print(f"  📄 Loaded {len(raw_logs):,} raw log entries")

    # ── Normalise records ──────────────────────────────────────────────────
    normalised: List[dict] = []
    for raw in raw_logs:
        record = normalize_record(raw, stats)
        if record is not None:
            normalised.append(record.to_dict())

    print(f"  ✅ Normalised {len(normalised):,} records "
          f"({stats.records_dropped} dropped)")

    if stats.drop_reasons:
        for reason, count in stats.drop_reasons.items():
            print(f"     ⚠️  {count} dropped: {reason}")

    # ── Store in DuckDB ────────────────────────────────────────────────────
    with VanguardDB(db_path) as db:
        inserted, skipped = db.bulk_insert_auth_logs(normalised)
        stats.records_stored = inserted
        stats.duplicates_skipped = skipped

    print(f"\n📊 {stats.summary_line()}")
    print(f"   Stored in {db_path}")

    return stats
