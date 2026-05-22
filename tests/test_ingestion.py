"""
Tests for the ingestion pipeline.

Tests cover UTC normalisation, deduplication, and malformed IP handling.
Run: python -m unittest tests/test_ingestion.py -v
"""

import unittest
import json
import tempfile
from pathlib import Path
from datetime import datetime, timezone
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from vanguard.ingestion.pipeline import (
    validate_ip,
    parse_timestamp_utc,
    normalize_record,
    is_business_hours,
    ip_to_country,
)
from vanguard.ingestion.schema import IngestionStats


def _make_raw(overrides: dict = None) -> dict:
    """Build a minimal valid raw log entry, applying any overrides."""
    base = {
        "timestamp": "2024-06-15T09:30:00+00:00",
        "user_id": "testuser",
        "source_ip": "10.0.0.1",
        "event_type": "ConsoleLogin",
        "resource": "AWS::Console",
        "success": True,
        "session_id": "sess-test-001",
        "user_agent": "Mozilla/5.0",
    }
    if overrides:
        base.update(overrides)
    return base


class TestIPValidation(unittest.TestCase):

    def test_valid_ipv4(self):
        self.assertEqual(validate_ip("192.168.1.1"), "192.168.1.1")

    def test_valid_ipv4_public(self):
        self.assertEqual(validate_ip("203.0.113.5"), "203.0.113.5")

    def test_invalid_ip_letters(self):
        self.assertIsNone(validate_ip("not.an.ip.addr"))

    def test_invalid_ip_out_of_range(self):
        self.assertIsNone(validate_ip("999.999.999.999"))

    def test_empty_string(self):
        self.assertIsNone(validate_ip(""))

    def test_valid_ipv6(self):
        result = validate_ip("::1")
        self.assertIsNotNone(result)


class TestTimestampNormalisation(unittest.TestCase):

    def test_utc_timestamp_stays_utc(self):
        ts = parse_timestamp_utc("2024-06-15T09:30:00+00:00")
        self.assertIsNotNone(ts)
        self.assertEqual(ts.tzinfo, timezone.utc)

    def test_non_utc_offset_converted_to_utc(self):
        # EST is UTC-5; 09:00 EST = 14:00 UTC
        ts = parse_timestamp_utc("2024-06-15T09:00:00-05:00")
        self.assertIsNotNone(ts)
        self.assertEqual(ts.tzinfo, timezone.utc)
        self.assertEqual(ts.hour, 14, "09:00 EST should be 14:00 UTC")

    def test_z_suffix_parsed(self):
        ts = parse_timestamp_utc("2024-06-15T09:30:00Z")
        self.assertIsNotNone(ts)
        self.assertEqual(ts.tzinfo, timezone.utc)

    def test_future_timestamp_rejected(self):
        ts = parse_timestamp_utc("2099-01-01T00:00:00+00:00")
        self.assertIsNone(ts, "Timestamps far in the future should be rejected")

    def test_malformed_timestamp_rejected(self):
        ts = parse_timestamp_utc("not-a-date")
        self.assertIsNone(ts)

    def test_empty_timestamp_rejected(self):
        ts = parse_timestamp_utc("")
        self.assertIsNone(ts)


class TestNormalizeRecord(unittest.TestCase):

    def test_valid_record_normalises(self):
        stats = IngestionStats()
        result = normalize_record(_make_raw(), stats)
        self.assertIsNotNone(result)
        self.assertEqual(stats.records_dropped, 0)

    def test_user_id_lowercased(self):
        stats = IngestionStats()
        result = normalize_record(_make_raw({"user_id": "JohnSMITH"}), stats)
        self.assertIsNotNone(result)
        self.assertEqual(result.user_id, "johnsmith")

    def test_user_id_stripped(self):
        stats = IngestionStats()
        result = normalize_record(_make_raw({"user_id": "  jsmith  "}), stats)
        self.assertIsNotNone(result)
        self.assertEqual(result.user_id, "jsmith")

    def test_malformed_ip_drops_record(self):
        stats = IngestionStats()
        result = normalize_record(_make_raw({"source_ip": "bad.ip"}), stats)
        self.assertIsNone(result)
        self.assertEqual(stats.records_dropped, 1)
        self.assertIn("malformed_ip", stats.drop_reasons)

    def test_future_timestamp_drops_record(self):
        stats = IngestionStats()
        result = normalize_record(_make_raw({"timestamp": "2099-01-01T00:00:00+00:00"}), stats)
        self.assertIsNone(result)
        self.assertEqual(stats.records_dropped, 1)

    def test_missing_session_id_drops_record(self):
        stats = IngestionStats()
        result = normalize_record(_make_raw({"session_id": ""}), stats)
        self.assertIsNone(result)
        self.assertEqual(stats.records_dropped, 1)
        self.assertIn("missing_session_id", stats.drop_reasons)

    def test_derived_hour_of_day(self):
        stats = IngestionStats()
        result = normalize_record(
            _make_raw({"timestamp": "2024-06-15T14:30:00+00:00"}), stats
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.hour_of_day, 14)

    def test_business_hours_flag_true(self):
        # Tuesday at 10am UTC
        stats = IngestionStats()
        result = normalize_record(
            _make_raw({"timestamp": "2024-06-11T10:00:00+00:00"}), stats
        )
        self.assertIsNotNone(result)
        self.assertTrue(result.is_business_hours)

    def test_business_hours_flag_false_weekend(self):
        # Saturday
        stats = IngestionStats()
        result = normalize_record(
            _make_raw({"timestamp": "2024-06-15T10:00:00+00:00"}), stats
        )
        self.assertIsNotNone(result)
        self.assertFalse(result.is_business_hours)


class TestDeduplication(unittest.TestCase):
    """
    Ingest the same file twice; row count should not double.
    This validates the idempotency requirement.
    """

    def test_double_ingest_does_not_duplicate(self):
        from vanguard.ingestion.pipeline import run_pipeline

        # Build a tiny log file
        logs = [_make_raw({"session_id": f"sess-{i}"}) for i in range(10)]
        tmp_log = tempfile.mktemp(suffix=".json")
        with open(tmp_log, "w") as f:
            json.dump(logs, f)

        tmp_db = tempfile.mktemp(suffix=".duckdb")

        # First ingest
        stats1 = run_pipeline(input_path=Path(tmp_log), db_path=Path(tmp_db))

        # Second ingest of same file
        stats2 = run_pipeline(input_path=Path(tmp_log), db_path=Path(tmp_db))

        # All records should be skipped as duplicates on second run
        self.assertEqual(stats2.records_stored, 0,
                         "Second ingest should store 0 new records (all duplicates)")
        self.assertEqual(stats2.duplicates_skipped, stats1.records_stored,
                         "Duplicates skipped count should equal first run's inserted count")


class TestIPCountryMapping(unittest.TestCase):

    def test_corp_ip_maps_to_canada(self):
        self.assertEqual(ip_to_country("10.0.1.100"), "CA")
        self.assertEqual(ip_to_country("192.168.1.50"), "CA")

    def test_tor_ip_maps_to_russia(self):
        self.assertEqual(ip_to_country("185.220.101.45"), "RU")

    def test_unknown_ip_maps_to_unknown(self):
        self.assertEqual(ip_to_country("1.2.3.4"), "UNKNOWN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
