"""
Tests for the log generator.

Using stdlib unittest — no pytest install required.
Run: python -m unittest tests/test_generator.py -v
"""

import unittest
import json
import tempfile
from pathlib import Path
from datetime import datetime, timezone

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from vanguard.generator.log_generator import (
    generate_logs,
    inject_brute_force,
    inject_off_hours_access,
    inject_impossible_travel,
    _make_log_entry,
)


REQUIRED_FIELDS = {
    "timestamp", "user_id", "source_ip", "event_type",
    "resource", "success", "session_id", "user_agent",
}


class TestLogFields(unittest.TestCase):
    """Every log entry must have all required fields."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mktemp(suffix=".json")
        generate_logs(days=5, num_users=3, inject_attacks=False,
                      output_path=Path(cls.tmp))
        with open(cls.tmp) as f:
            cls.logs = json.load(f)

    def test_logs_not_empty(self):
        self.assertGreater(len(self.logs), 0,
                           "Generator should produce at least one log entry")

    def test_all_required_fields_present(self):
        for i, entry in enumerate(self.logs):
            missing = REQUIRED_FIELDS - set(entry.keys())
            self.assertEqual(missing, set(),
                             f"Entry {i} missing fields: {missing}")

    def test_success_field_is_bool(self):
        for entry in self.logs:
            self.assertIsInstance(entry["success"], bool,
                                  f"'success' must be bool, got {type(entry['success'])}")

    def test_timestamps_are_valid_iso8601(self):
        for entry in self.logs:
            ts = entry["timestamp"]
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                self.assertIsNotNone(dt)
            except ValueError:
                self.fail(f"Invalid ISO 8601 timestamp: {ts!r}")

    def test_timestamps_not_in_future(self):
        now = datetime.now(timezone.utc)
        for entry in self.logs:
            ts = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            self.assertLessEqual(ts, now,
                                 f"Timestamp {ts} is in the future")

    def test_session_ids_are_nonempty_strings(self):
        for entry in self.logs:
            self.assertIsInstance(entry["session_id"], str)
            self.assertGreater(len(entry["session_id"]), 0)

    def test_user_ids_are_strings(self):
        for entry in self.logs:
            self.assertIsInstance(entry["user_id"], str)


class TestAttackInjection(unittest.TestCase):
    """Attack scenarios must be present when inject_attacks=True."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mktemp(suffix=".json")
        generate_logs(days=30, num_users=5, inject_attacks=True,
                      output_path=Path(cls.tmp))
        with open(cls.tmp) as f:
            cls.logs = json.load(f)

    def test_brute_force_user_present(self):
        jsmith_fails = [
            e for e in self.logs
            if e["user_id"] == "jsmith" and not e["success"]
        ]
        self.assertGreaterEqual(len(jsmith_fails), 10,
                                "Brute force scenario: expected >=10 failed logins for jsmith")

    def test_off_hours_user_present(self):
        admin_logins = [
            e for e in self.logs
            if e["user_id"] == "admin_svc"
        ]
        self.assertGreater(len(admin_logins), 0,
                           "Off-hours scenario: admin_svc should have at least one login")

    def test_impossible_travel_user_present(self):
        alee_logins = [
            e for e in self.logs
            if e["user_id"] == "alee"
        ]
        self.assertGreater(len(alee_logins), 0,
                           "Impossible travel scenario: alee should have at least one login")

    def test_brute_force_logs_have_high_failure_rate(self):
        jsmith_logins = [e for e in self.logs if e["user_id"] == "jsmith"]
        if not jsmith_logins:
            self.skipTest("jsmith not found")
        failures = sum(1 for e in jsmith_logins if not e["success"])
        failure_rate = failures / len(jsmith_logins)
        self.assertGreater(failure_rate, 0.5,
                           f"jsmith failure rate {failure_rate:.1%} should be > 50%")

    def test_no_attacks_when_disabled(self):
        tmp = tempfile.mktemp(suffix=".json")
        generate_logs(days=10, num_users=5, inject_attacks=False,
                      output_path=Path(tmp))
        with open(tmp) as f:
            logs = json.load(f)

        jsmith_entries = [e for e in logs if e["user_id"] == "jsmith"]
        admin_svc_entries = [e for e in logs if e["user_id"] == "admin_svc"]
        # Attack users are only created by the inject functions
        self.assertEqual(len(jsmith_entries), 0,
                         "jsmith should not appear when inject_attacks=False")
        self.assertEqual(len(admin_svc_entries), 0,
                         "admin_svc should not appear when inject_attacks=False")


class TestLogSorting(unittest.TestCase):
    """Generated logs should be in chronological order."""

    def test_logs_are_sorted_by_timestamp(self):
        tmp = tempfile.mktemp(suffix=".json")
        generate_logs(days=5, num_users=3, inject_attacks=False,
                      output_path=Path(tmp))
        with open(tmp) as f:
            logs = json.load(f)

        timestamps = [e["timestamp"] for e in logs]
        self.assertEqual(timestamps, sorted(timestamps),
                         "Log entries should be sorted by timestamp")


if __name__ == "__main__":
    unittest.main(verbosity=2)
