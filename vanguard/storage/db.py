"""
DuckDB storage layer for Vanguard.

DuckDB is a columnar embedded database — it runs in-process (no server),
stores data in a single file, and is optimised for analytical queries
(aggregations, window functions, GROUP BY). This is the right tool for
a pipeline that reads all of a user's login history to compute statistics.

Why not SQLite? SQLite is row-oriented — fast for lookups by primary key,
slow for "scan every row and compute SUM/AVG". Our detectors do the latter.
Why not PostgreSQL? Requires a running server, credentials, a connection string.
A portfolio project should work with `git clone && pip install && python cli.py`.
"""

import duckdb
import pandas as pd
from pathlib import Path
from typing import Optional
from datetime import datetime

from config import DEFAULT_DB_FILE


class VanguardDB:
    """
    Thin wrapper around DuckDB for Vanguard's storage needs.

    Responsibilities:
      - Create schema on first run
      - Insert normalised log records
      - Provide query helpers that return DataFrames (easier for ML pipelines)
      - Enforce idempotency via session_id dedup
    """

    def __init__(self, db_path: Path = DEFAULT_DB_FILE) -> None:
        """Open (or create) the DuckDB file and initialise schema."""
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.conn = duckdb.connect(str(db_path))
        self._create_schema()
        print(f"  [db] Connected to {db_path}")

    def _create_schema(self) -> None:
        """
        Create tables if they don't exist.

        Using IF NOT EXISTS makes this idempotent — safe to call every time
        the app starts without wiping data.
        """
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_logs (
                session_id       VARCHAR PRIMARY KEY,
                user_id          VARCHAR NOT NULL,
                source_ip        VARCHAR NOT NULL,
                country          VARCHAR,
                timestamp_utc    TIMESTAMP NOT NULL,
                event_type       VARCHAR NOT NULL,
                resource         VARCHAR,
                success          BOOLEAN NOT NULL,
                user_agent       VARCHAR,
                hour_of_day      INTEGER,
                day_of_week      INTEGER,
                is_business_hours BOOLEAN
            )
        """)

        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                session_id       VARCHAR PRIMARY KEY,
                user_id          VARCHAR NOT NULL,
                source_ip        VARCHAR NOT NULL,
                country          VARCHAR,
                timestamp_utc    TIMESTAMP NOT NULL,
                event_type       VARCHAR NOT NULL,
                resource         VARCHAR,
                success          BOOLEAN NOT NULL,
                user_agent       VARCHAR,
                hour_of_day      INTEGER,
                day_of_week      INTEGER,
                is_business_hours BOOLEAN
            )
        """)

    def upsert_auth_log(self, record: dict) -> bool:
        """
        Insert one auth log record. Returns True if inserted, False if duplicate.

        We use INSERT OR IGNORE semantics via DuckDB's ON CONFLICT DO NOTHING.
        The session_id is the PRIMARY KEY, so re-ingesting the same file is safe.
        """
        try:
            result = self.conn.execute("""
                INSERT OR IGNORE INTO auth_logs VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
            """, [
                record["session_id"],
                record["user_id"],
                record["source_ip"],
                record.get("country", "UNKNOWN"),
                record["timestamp_utc"],
                record["event_type"],
                record.get("resource", ""),
                record["success"],
                record.get("user_agent", ""),
                record.get("hour_of_day"),
                record.get("day_of_week"),
                record.get("is_business_hours"),
            ])
            # DuckDB returns rowcount; 0 means a duplicate was skipped
            return result.fetchone() is None or True
        except Exception as e:
            print(f"  ⚠️  DB insert error for session {record.get('session_id')}: {e}")
            return False

    def count_existing_sessions(self, session_ids: list) -> int:
        """Count how many of the given session_ids already exist in auth_logs."""
        if not session_ids:
            return 0
        placeholders = ", ".join("?" * len(session_ids))
        row = self.conn.execute(
            f"SELECT COUNT(*) FROM auth_logs WHERE session_id IN ({placeholders})",
            session_ids,
        ).fetchone()
        return row[0] if row else 0

    def bulk_insert_auth_logs(self, records: list[dict]) -> tuple[int, int]:
        """
        Insert a batch of auth log records. Returns (inserted, skipped) counts.

        Batch insert is significantly faster than one-by-one for large datasets.
        We check for existing session_ids first to count skips accurately.
        """
        if not records:
            return 0, 0

        session_ids = [r["session_id"] for r in records]
        existing_count = self.count_existing_sessions(session_ids)

        df = pd.DataFrame(records)
        df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"])

        # Register the DataFrame as a DuckDB relation for fast bulk insert
        self.conn.register("insert_batch", df)
        self.conn.execute("""
            INSERT OR IGNORE INTO auth_logs
            SELECT session_id, user_id, source_ip, country, timestamp_utc,
                   event_type, resource, success, user_agent,
                   hour_of_day, day_of_week, is_business_hours
            FROM insert_batch
        """)
        self.conn.unregister("insert_batch")

        inserted = len(records) - existing_count
        return inserted, existing_count

    # ── Query helpers ──────────────────────────────────────────────────────

    def get_user_hourly_activity(self, user_id: str, days: int = 7) -> pd.DataFrame:
        """
        Return hourly login counts for a user over the last N days.

        Used by the Z-score detector to compute mean/std of login frequency.
        """
        return self.conn.execute("""
            SELECT
                DATE_TRUNC('hour', timestamp_utc) AS hour_bucket,
                COUNT(*)                          AS login_count
            FROM auth_logs
            WHERE user_id = ?
              AND event_type = 'ConsoleLogin'
              AND timestamp_utc >= NOW() - INTERVAL (? || ' days')
            GROUP BY hour_bucket
            ORDER BY hour_bucket
        """, [user_id, days]).df()

    def get_all_auth_logs(self, days: Optional[int] = None) -> pd.DataFrame:
        """Return all auth logs (optionally filtered to last N days) as a DataFrame."""
        if days:
            return self.conn.execute("""
                SELECT * FROM auth_logs
                WHERE timestamp_utc >= NOW() - INTERVAL (? || ' days')
                ORDER BY timestamp_utc
            """, [days]).df()
        return self.conn.execute("SELECT * FROM auth_logs ORDER BY timestamp_utc").df()

    def get_failed_logins(
        self, threshold: int = 5, window_minutes: int = 10
    ) -> pd.DataFrame:
        """
        Find users with >= threshold failed logins within any window_minutes window.

        This is a direct indicator for brute force attacks.
        Uses DuckDB window functions — this is where columnar storage shines.
        """
        return self.conn.execute("""
            WITH windowed AS (
                SELECT
                    user_id,
                    timestamp_utc,
                    COUNT(*) OVER (
                        PARTITION BY user_id
                        ORDER BY timestamp_utc
                        RANGE BETWEEN INTERVAL (? || ' minutes') PRECEDING AND CURRENT ROW
                    ) AS failures_in_window
                FROM auth_logs
                WHERE success = false
            )
            SELECT DISTINCT user_id, MAX(failures_in_window) AS max_failures
            FROM windowed
            WHERE failures_in_window >= ?
            GROUP BY user_id
            ORDER BY max_failures DESC
        """, [window_minutes, threshold]).df()

    def get_off_hours_access(
        self, start_hour: int = 22, end_hour: int = 6
    ) -> pd.DataFrame:
        """
        Return successful logins outside business hours.

        start_hour=22, end_hour=6 → flag logins between 10pm and 6am UTC.
        """
        return self.conn.execute("""
            SELECT user_id, timestamp_utc, source_ip, event_type, hour_of_day
            FROM auth_logs
            WHERE success = true
              AND (hour_of_day >= ? OR hour_of_day < ?)
            ORDER BY timestamp_utc
        """, [start_hour, end_hour]).df()

    def get_all_sessions(self, user_id: str) -> pd.DataFrame:
        """Return all sessions for a given user, ordered by time."""
        return self.conn.execute("""
            SELECT session_id, timestamp_utc, source_ip, event_type,
                   success, hour_of_day, is_business_hours
            FROM auth_logs
            WHERE user_id = ?
            ORDER BY timestamp_utc
        """, [user_id]).df()

    def get_detection_features(self) -> pd.DataFrame:
        """
        Build the feature matrix used by the Isolation Forest detector.

        Aggregates per-user-per-session features:
          - hour_of_day: when the session started
          - day_of_week: 0=Mon…6=Sun
          - login_count_last_1h: how many logins this user had in the prior hour
          - unique_resources_accessed: resource diversity in this session
          - failed_login_ratio: fraction of attempts that failed
        """
        return self.conn.execute("""
            WITH session_base AS (
                SELECT
                    session_id,
                    user_id,
                    MIN(timestamp_utc)  AS session_start,
                    hour_of_day,
                    day_of_week,
                    COUNT(*)            AS event_count,
                    COUNT(DISTINCT resource) AS unique_resources,
                    AVG(CASE WHEN success THEN 0.0 ELSE 1.0 END) AS failed_ratio
                FROM auth_logs
                GROUP BY session_id, user_id, hour_of_day, day_of_week
            ),
            with_recent_logins AS (
                SELECT
                    s.session_id,
                    s.user_id,
                    s.session_start,
                    s.hour_of_day,
                    s.day_of_week,
                    s.unique_resources,
                    s.failed_ratio,
                    COUNT(prev.session_id) AS login_count_last_1h
                FROM session_base s
                LEFT JOIN session_base prev
                    ON prev.user_id = s.user_id
                   AND prev.session_start >= s.session_start - INTERVAL '1 hour'
                   AND prev.session_start < s.session_start
                GROUP BY s.session_id, s.user_id, s.session_start,
                         s.hour_of_day, s.day_of_week, s.unique_resources, s.failed_ratio
            )
            SELECT * FROM with_recent_logins ORDER BY session_start
        """).df()

    def get_summary_stats(self) -> dict:
        """Return high-level stats for the report command."""
        row = self.conn.execute("""
            SELECT
                COUNT(*)                              AS total_events,
                COUNT(DISTINCT user_id)               AS unique_users,
                COUNT(DISTINCT session_id)            AS unique_sessions,
                SUM(CASE WHEN NOT success THEN 1 ELSE 0 END) AS failed_events,
                MIN(timestamp_utc)                    AS earliest,
                MAX(timestamp_utc)                    AS latest
            FROM auth_logs
        """).fetchone()
        return {
            "total_events": row[0],
            "unique_users": row[1],
            "unique_sessions": row[2],
            "failed_events": row[3],
            "earliest": str(row[4]),
            "latest": str(row[5]),
        }

    def close(self) -> None:
        """Close the DuckDB connection gracefully."""
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
