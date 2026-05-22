"""
Tests for the detection modules.

Tests cover:
  - Z-score returns HIGH severity for obvious outliers
  - Isolation Forest trains without error
  - BaseDetector enforces the abstract interface
Run: python -m unittest tests/test_detectors.py -v
"""

import unittest
import sys
from pathlib import Path
from datetime import datetime, timezone, timedelta

import pandas as pd
import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))

from vanguard.detection.base_detector import BaseDetector
from vanguard.detection.zscore_detector import ZScoreDetector
from vanguard.detection.isolation_forest import IsolationForestDetector
from vanguard.ingestion.schema import Detection


# ── Helpers ────────────────────────────────────────────────────────────────

def _make_auth_df(rows: list[dict]) -> pd.DataFrame:
    """Build a minimal auth_logs DataFrame from a list of dicts."""
    df = pd.DataFrame(rows)
    df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)
    return df


def _login_row(
    user_id: str,
    dt: datetime,
    success: bool = True,
    resource: str = "AWS::Console",
) -> dict:
    """Build one row that matches the auth_logs schema."""
    return {
        "session_id": f"{user_id}-{dt.isoformat()}",
        "user_id": user_id,
        "source_ip": "10.0.0.1",
        "country": "CA",
        "timestamp_utc": dt.isoformat(),
        "event_type": "ConsoleLogin",
        "resource": resource,
        "success": success,
        "user_agent": "Mozilla/5.0",
        "hour_of_day": dt.hour,
        "day_of_week": dt.weekday(),
        "is_business_hours": 8 <= dt.hour < 18 and dt.weekday() < 5,
    }


# ── Z-Score tests ──────────────────────────────────────────────────────────

class TestZScoreDetector(unittest.TestCase):

    def _build_normal_user(self, user_id: str, days: int, logins_per_day: int) -> list:
        """Build a list of normal login rows at 9am each day."""
        rows = []
        base = datetime(2024, 1, 1, 9, 0, 0, tzinfo=timezone.utc)
        for d in range(days):
            dt = base + timedelta(days=d)
            if dt.weekday() >= 5:
                continue
            for _ in range(logins_per_day):
                rows.append(_login_row(user_id, dt))
        return rows

    def test_high_severity_for_obvious_outlier(self):
        """
        A user who normally logs in once per hour should be flagged HIGH
        if they suddenly log in 20 times in one hour (Z >> 3.5).
        """
        base = datetime(2024, 1, 1, 9, 0, tzinfo=timezone.utc)

        # Training: 21 days of 1 login per weekday morning
        train_rows = self._build_normal_user("alice", 21, 1)
        train_df = _make_auth_df(train_rows)

        detector = ZScoreDetector()
        detector.train(train_df)

        # Detection: one hour with 20 logins (far above baseline)
        detect_dt = datetime(2024, 1, 22, 9, 0, tzinfo=timezone.utc)
        attack_rows = [
            _login_row("alice", detect_dt + timedelta(minutes=i))
            for i in range(20)
        ]
        detect_df = _make_auth_df(attack_rows)

        detections = detector.detect(detect_df)

        self.assertGreater(len(detections), 0, "Should detect at least one anomaly")
        severities = [d.severity for d in detections]
        self.assertIn("HIGH", severities,
                      f"Expected HIGH severity, got: {severities}")

    def test_no_detection_for_normal_activity(self):
        """Normal activity within 1 std dev should not be flagged."""
        train_rows = self._build_normal_user("bob", 21, 1)
        train_df = _make_auth_df(train_rows)

        detector = ZScoreDetector()
        detector.train(train_df)

        # Detection: 1 login — same as training (Z ≈ 0)
        detect_dt = datetime(2024, 1, 22, 9, 0, tzinfo=timezone.utc)
        detect_df = _make_auth_df([_login_row("bob", detect_dt)])

        detections = detector.detect(detect_df)
        self.assertEqual(len(detections), 0,
                         "Normal activity should not generate alerts")

    def test_skips_user_with_no_baseline(self):
        """A user in the detect set but not the train set should be silently skipped."""
        train_rows = self._build_normal_user("alice", 21, 1)
        train_df = _make_auth_df(train_rows)

        detector = ZScoreDetector()
        detector.train(train_df)

        # Detect with a completely different user
        detect_dt = datetime(2024, 1, 22, 9, 0, tzinfo=timezone.utc)
        detect_df = _make_auth_df([_login_row("totally_new_user", detect_dt)])

        detections = detector.detect(detect_df)
        self.assertEqual(len(detections), 0,
                         "Users without baseline should not generate alerts")

    def test_detection_output_has_required_fields(self):
        """Each Detection object must have all required attributes."""
        train_rows = self._build_normal_user("carol", 21, 1)
        train_df = _make_auth_df(train_rows)

        detector = ZScoreDetector()
        detector.train(train_df)

        detect_dt = datetime(2024, 1, 22, 9, 0, tzinfo=timezone.utc)
        attack_rows = [
            _login_row("carol", detect_dt + timedelta(minutes=i))
            for i in range(25)
        ]
        detect_df = _make_auth_df(attack_rows)
        detections = detector.detect(detect_df)

        if detections:
            d = detections[0]
            self.assertIsInstance(d.user_id, str)
            self.assertIsInstance(d.severity, str)
            self.assertIn(d.severity, ("LOW", "MED", "HIGH"))
            self.assertIsInstance(d.score, float)
            self.assertIsInstance(d.timestamp_utc, datetime)

    def test_raises_if_detect_called_before_train(self):
        """detect() before train() must raise RuntimeError, not silently fail."""
        detector = ZScoreDetector()
        with self.assertRaises(RuntimeError):
            detector.detect(pd.DataFrame())

    def test_explain_returns_string(self):
        detector = ZScoreDetector()
        explanation = detector.explain()
        self.assertIsInstance(explanation, str)
        self.assertGreater(len(explanation), 10)


# ── Isolation Forest tests ─────────────────────────────────────────────────

class TestIsolationForestDetector(unittest.TestCase):

    def _build_feature_df(self, n_normal: int = 100, add_anomaly: bool = False) -> pd.DataFrame:
        """
        Build a synthetic feature DataFrame for Isolation Forest.
        Normal sessions: business hours, low failure rate, few resources.
        Anomalous session (if requested): 3am, high failure rate, many resources.
        """
        rng = np.random.default_rng(42)
        rows = []
        base = datetime(2024, 1, 1, 9, 0, tzinfo=timezone.utc)

        for i in range(n_normal):
            dt = base + timedelta(hours=i * 8)
            rows.append({
                "session_id": f"sess-normal-{i}",
                "user_id": f"user{i % 5}",
                "session_start": dt.isoformat(),
                "hour_of_day": float(rng.integers(8, 18)),
                "day_of_week": float(rng.integers(0, 5)),
                "login_count_last_1h": float(rng.integers(0, 2)),
                "unique_resources": float(rng.integers(1, 4)),
                "failed_ratio": float(rng.uniform(0, 0.1)),
            })

        if add_anomaly:
            rows.append({
                "session_id": "sess-attack",
                "user_id": "jsmith",
                "session_start": (base + timedelta(days=25, hours=3)).isoformat(),
                "hour_of_day": 3.0,   # 3am
                "day_of_week": 6.0,   # Sunday
                "login_count_last_1h": 15.0,  # Burst
                "unique_resources": 20.0,     # Lateral movement
                "failed_ratio": 0.9,          # Brute force
            })

        return pd.DataFrame(rows)

    def test_trains_without_error(self):
        """IsolationForestDetector.train() should complete without exceptions."""
        df = self._build_feature_df(n_normal=100)
        detector = IsolationForestDetector()
        try:
            detector.train(df)
        except Exception as e:
            self.fail(f"train() raised {type(e).__name__}: {e}")

    def test_detects_obvious_anomaly(self):
        """An extreme outlier session should be flagged."""
        train_df = self._build_feature_df(n_normal=100)
        test_df = self._build_feature_df(n_normal=5, add_anomaly=True)

        detector = IsolationForestDetector()
        detector.train(train_df)
        detections = detector.detect(test_df)

        attack_detections = [d for d in detections if d.user_id == "jsmith"]
        self.assertGreater(len(attack_detections), 0,
                           "Extreme outlier session should be detected")

    def test_raises_if_detect_called_before_train(self):
        detector = IsolationForestDetector()
        with self.assertRaises(RuntimeError):
            detector.detect(pd.DataFrame())

    def test_empty_dataframe_returns_empty_list(self):
        df = self._build_feature_df(n_normal=50)
        detector = IsolationForestDetector()
        detector.train(df)
        result = detector.detect(pd.DataFrame())
        self.assertEqual(result, [])

    def test_explain_returns_string(self):
        detector = IsolationForestDetector()
        explanation = detector.explain()
        self.assertIsInstance(explanation, str)
        self.assertGreater(len(explanation), 10)


# ── BaseDetector abstract interface tests ──────────────────────────────────

class TestBaseDetectorInterface(unittest.TestCase):

    def test_cannot_instantiate_base_directly(self):
        """BaseDetector is abstract — instantiating it directly must raise TypeError."""
        with self.assertRaises(TypeError):
            BaseDetector()

    def test_concrete_class_missing_name_raises(self):
        """A subclass that forgets to implement `name` must fail at instantiation."""
        class IncompleteDetector(BaseDetector):
            def train(self, df): pass
            def detect(self, df): return []
            def explain(self): return ""
            # Missing `name` property

        with self.assertRaises(TypeError):
            IncompleteDetector()

    def test_concrete_class_missing_train_raises(self):
        class IncompleteDetector(BaseDetector):
            @property
            def name(self): return "test"
            def detect(self, df): return []
            def explain(self): return ""

        with self.assertRaises(TypeError):
            IncompleteDetector()

    def test_concrete_class_missing_detect_raises(self):
        class IncompleteDetector(BaseDetector):
            @property
            def name(self): return "test"
            def train(self, df): pass
            def explain(self): return ""

        with self.assertRaises(TypeError):
            IncompleteDetector()

    def test_concrete_class_missing_explain_raises(self):
        class IncompleteDetector(BaseDetector):
            @property
            def name(self): return "test"
            def train(self, df): pass
            def detect(self, df): return []

        with self.assertRaises(TypeError):
            IncompleteDetector()

    def test_summary_no_detections(self):
        detector = ZScoreDetector()
        result = detector.summary([])
        self.assertIn("No anomalies", result)

    def test_summary_with_detections(self):
        detector = ZScoreDetector()
        fake = Detection(
            detector_name="test",
            user_id="alice",
            timestamp_utc=datetime(2024, 1, 1, tzinfo=timezone.utc),
            severity="HIGH",
            score=4.2,
            description="test alert",
        )
        result = detector.summary([fake])
        self.assertIn("HIGH", result)
        self.assertIn("1", result)

    def test_to_json_serialises_detections(self):
        import json
        detector = ZScoreDetector()
        fake = Detection(
            detector_name="test",
            user_id="alice",
            timestamp_utc=datetime(2024, 1, 1, tzinfo=timezone.utc),
            severity="HIGH",
            score=4.2,
            description="test alert",
        )
        result = detector.to_json([fake])
        parsed = json.loads(result)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["user_id"], "alice")
        self.assertEqual(parsed[0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main(verbosity=2)
