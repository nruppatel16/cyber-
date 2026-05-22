"""
Z-score anomaly detector for user login frequency.

Algorithm summary (whiteboard version):
  1. For each user, compute a baseline: mean and std of logins per hour
     using a 14-day rolling window.
  2. For each hour in the detection window, compute:
     Z = (observed_count - mean) / std
  3. If |Z| > threshold, it's anomalous. Severity scales with |Z|.

Why Z-score?
  - Dead simple to implement and explain
  - Requires no labelled data (unsupervised)
  - Computationally cheap — can run on millions of records in seconds
  - Threshold is interpretable: "2.5 standard deviations from the mean"
"""

import pandas as pd
import numpy as np
from datetime import datetime, timezone
from typing import List, Dict, Tuple

from vanguard.detection.base_detector import BaseDetector
from vanguard.ingestion.schema import Detection
from config import (
    ZSCORE_THRESHOLD_LOW,
    ZSCORE_THRESHOLD_MED,
    ZSCORE_THRESHOLD_HIGH,
    ZSCORE_BASELINE_DAYS,
    ZSCORE_MIN_HISTORY_DAYS,
)


class ZScoreDetector(BaseDetector):
    """
    Detects anomalous login frequency using per-user Z-score.

    Trained on a rolling window of historical login counts per hour.
    Flags hours where a user's login count deviates significantly
    from their personal baseline.
    """

    def __init__(self) -> None:
        # Stores per-user baselines: {user_id: (mean, std, sample_count)}
        self._baselines: Dict[str, Tuple[float, float, int]] = {}
        self._trained = False

    @property
    def name(self) -> str:
        return "Z-Score Login Frequency Detector"

    def train(self, df: pd.DataFrame) -> None:
        """
        Build per-user login frequency baselines from historical data.

        For each user:
          - Count logins per hour (bucketed to the hour)
          - Compute mean and std across all hours in the training window
          - Skip users with fewer than ZSCORE_MIN_HISTORY_DAYS of data
            (not enough data to establish a reliable baseline)
        """
        if df.empty:
            print("  ⚠️  Z-score: training DataFrame is empty")
            return

        df = df.copy()
        df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)

        # Filter to auth events (logins), not access events
        auth_df = df[df["event_type"] == "ConsoleLogin"].copy()
        if auth_df.empty:
            print("  ⚠️  Z-score: no ConsoleLogin events found for training")
            return

        # Bucket each event to its hour
        auth_df["hour_bucket"] = auth_df["timestamp_utc"].dt.floor("h")

        # Count logins per user per hour
        hourly_counts = (
            auth_df.groupby(["user_id", "hour_bucket"])
            .size()
            .reset_index(name="login_count")
        )

        min_hours = ZSCORE_MIN_HISTORY_DAYS * 24  # At least N days of hourly data

        trained_count = 0
        skipped_count = 0

        for user_id, user_data in hourly_counts.groupby("user_id"):
            sample_count = len(user_data)

            if sample_count < ZSCORE_MIN_HISTORY_DAYS:
                # Not enough history to establish a reliable baseline.
                # A user with only 1 day of data could have a std of 0,
                # which would make Z-score division undefined.
                skipped_count += 1
                continue

            mean = user_data["login_count"].mean()
            std = user_data["login_count"].std()

            # If std == 0, every hour has exactly the same count.
            # Z-score is undefined (division by zero). Use a small epsilon
            # so we can still score: very stable users with any deviation
            # will show a moderate Z-score.
            if std == 0:
                std = 0.5  # Arbitrary small value; any nonzero deviation is notable

            self._baselines[user_id] = (mean, std, sample_count)
            trained_count += 1

        self._trained = True
        print(f"  [zscore] Trained baselines for {trained_count} users "
              f"({skipped_count} skipped — insufficient history)")

    def _compute_z_score(self, observed: float, user_id: str) -> Tuple[float, float, float]:
        """
        Compute Z-score for an observed value against a user's baseline.

        Returns: (z_score, mean, std)
        Returns (0, 0, 0) if no baseline exists for this user.
        """
        if user_id not in self._baselines:
            return 0.0, 0.0, 0.0

        mean, std, _ = self._baselines[user_id]
        z = (observed - mean) / std
        return z, mean, std

    def _assign_severity(self, z_score: float) -> str:
        """Map a Z-score magnitude to LOW/MED/HIGH severity."""
        abs_z = abs(z_score)
        if abs_z >= ZSCORE_THRESHOLD_HIGH:
            return "HIGH"
        elif abs_z >= ZSCORE_THRESHOLD_MED:
            return "MED"
        elif abs_z >= ZSCORE_THRESHOLD_LOW:
            return "LOW"
        return "NONE"

    def detect(self, df: pd.DataFrame) -> List[Detection]:
        """
        Run Z-score detection on a DataFrame of log records.

        For each user, bucket their logins by hour and compute Z-scores
        against their trained baseline. Return a Detection for each hour
        that exceeds the minimum threshold.
        """
        if not self._trained:
            raise RuntimeError("ZScoreDetector.detect() called before train()")

        if df.empty:
            return []

        df = df.copy()
        df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)

        auth_df = df[df["event_type"] == "ConsoleLogin"].copy()
        if auth_df.empty:
            return []

        auth_df["hour_bucket"] = auth_df["timestamp_utc"].dt.floor("h")

        hourly_counts = (
            auth_df.groupby(["user_id", "hour_bucket"])
            .size()
            .reset_index(name="login_count")
        )

        detections: List[Detection] = []

        for _, row in hourly_counts.iterrows():
            user_id = row["user_id"]
            hour_bucket = row["hour_bucket"]
            observed = float(row["login_count"])

            if user_id not in self._baselines:
                continue  # No baseline → can't score → skip

            z, mean, std = self._compute_z_score(observed, user_id)
            severity = self._assign_severity(z)

            if severity == "NONE":
                continue  # Not anomalous

            ts = hour_bucket.to_pydatetime()
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)

            detections.append(Detection(
                detector_name=self.name,
                user_id=user_id,
                timestamp_utc=ts,
                severity=severity,
                score=round(z, 3),
                description=(
                    f"User '{user_id}' had {int(observed)} logins in the hour "
                    f"starting {hour_bucket.strftime('%Y-%m-%d %H:%M UTC')}. "
                    f"Their baseline is {mean:.1f} ± {std:.1f} logins/hr. "
                    f"Z-score: {z:.2f}."
                ),
                features={
                    "observed_logins": int(observed),
                    "baseline_mean": round(mean, 2),
                    "baseline_std": round(std, 2),
                    "z_score": round(z, 3),
                    "hour_bucket": str(hour_bucket),
                },
            ))

        return detections

    def explain(self) -> str:
        return """
Z-Score Login Frequency Detector
─────────────────────────────────
Computes a statistical baseline (mean and standard deviation) of login
frequency per user per hour over a 14-day training window. For each hour
in the detection window, computes:

    Z = (observed_login_count - mean) / std_dev

Anomaly thresholds:
  |Z| > 2.0 → LOW    (outside ~95% of normal distribution)
  |Z| > 2.5 → MED    (outside ~98.8% of normal distribution)
  |Z| > 3.5 → HIGH   (outside ~99.98% of normal distribution)

Known limitation: assumes login frequency is normally distributed.
In reality, login frequency is often Poisson-distributed (discrete counts,
no negative values). This simplification is documented honestly.
"""
