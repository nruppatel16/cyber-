"""
Data models for Vanguard's ingestion pipeline.

Using dataclasses instead of dicts because:
  - Field names are explicit and typo-resistant
  - Type hints make intent clear
  - Easy to convert to/from dict for JSON serialisation
  - No extra library needed (stdlib since Python 3.7)
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional


@dataclass
class RawLogEntry:
    """One line from a raw JSON log file, before any normalisation."""

    timestamp: str          # ISO 8601 string — may or may not be UTC
    user_id: str
    source_ip: str
    event_type: str         # e.g. "ConsoleLogin", "AssumeRole", "GetObject"
    resource: str           # AWS ARN or descriptive name
    success: bool
    session_id: str         # Unique per login session — used as dedup key
    user_agent: str


@dataclass
class NormalizedAuthLog:
    """
    Auth log after normalisation: timestamps are UTC, IPs validated,
    derived fields added.
    """

    session_id: str          # Primary key / dedup key
    user_id: str             # Lowercased, stripped
    source_ip: str
    country: str             # Derived from IP via static lookup
    timestamp_utc: datetime  # Always UTC — no ambiguity
    event_type: str
    resource: str
    success: bool
    user_agent: str
    hour_of_day: int         # 0–23, derived from timestamp_utc
    day_of_week: int         # 0=Mon … 6=Sun, derived from timestamp_utc
    is_business_hours: bool  # True if 8am–6pm Mon–Fri UTC

    def to_dict(self) -> dict:
        """Serialize to plain dict, converting datetime to ISO string."""
        d = asdict(self)
        d["timestamp_utc"] = self.timestamp_utc.isoformat()
        return d


@dataclass
class NormalizedAccessLog:
    """Resource access log (S3 GetObject, IAM calls, etc.) after normalisation."""

    session_id: str
    user_id: str
    source_ip: str
    country: str
    timestamp_utc: datetime
    event_type: str
    resource: str
    success: bool
    user_agent: str
    hour_of_day: int
    day_of_week: int
    is_business_hours: bool

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp_utc"] = self.timestamp_utc.isoformat()
        return d


@dataclass
class IngestionStats:
    """
    Summary statistics for one ingestion run.

    Returned by the pipeline so the CLI can print a human-readable
    summary without caring about internals.
    """

    records_processed: int = 0
    records_stored: int = 0
    records_dropped: int = 0
    duplicates_skipped: int = 0
    drop_reasons: dict = field(default_factory=dict)

    def add_drop(self, reason: str) -> None:
        """Increment the drop counter and record the reason."""
        self.records_dropped += 1
        self.drop_reasons[reason] = self.drop_reasons.get(reason, 0) + 1

    def summary_line(self) -> str:
        """One-line human-readable summary for CLI output."""
        reasons = ", ".join(
            f"{count} {reason}" for reason, count in self.drop_reasons.items()
        )
        drop_detail = f" ({reasons})" if reasons else ""
        return (
            f"Ingested {self.records_stored:,} records. "
            f"Dropped {self.records_dropped}{drop_detail}. "
            f"Skipped {self.duplicates_skipped} duplicates."
        )


@dataclass
class Detection:
    """
    A single anomaly detection result from any detector.

    All detectors produce this same shape so the CLI and reporting layer
    don't need to know which detector fired.
    """

    detector_name: str       # "zscore" or "isolation_forest"
    user_id: str
    timestamp_utc: datetime
    severity: str            # "LOW", "MED", or "HIGH"
    score: float             # Raw score (Z-score or IF anomaly score)
    description: str         # Human-readable explanation of why this fired
    features: dict = field(default_factory=dict)  # Feature values that drove the alert

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp_utc"] = self.timestamp_utc.isoformat()
        return d
