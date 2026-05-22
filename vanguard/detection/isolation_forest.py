"""
Isolation Forest anomaly detector for privileged access patterns.

Isolation Forest works by building random decision trees and measuring
how many splits it takes to isolate each data point. Anomalies are
isolated quickly (few splits) because they occupy sparse regions of the
feature space. Normal points need many splits because they cluster together.

Key insight: you don't need labelled data (no "this is an attack" labels).
The algorithm learns what "normal" looks like and flags outliers.
This is unsupervised learning — critical for security because you can't
always know in advance what attacks look like.
"""

import pandas as pd
import numpy as np
from datetime import datetime, timezone
from typing import List

from sklearn.ensemble import IsolationForest

from vanguard.detection.base_detector import BaseDetector
from vanguard.ingestion.schema import Detection
from config import (
    IFOREST_CONTAMINATION,
    IFOREST_TRAIN_DAYS,
    IFOREST_N_ESTIMATORS,
    IFOREST_RANDOM_STATE,
)

# Features used for training. Each has a documented reason.
# Changing this list changes what the detector is sensitive to.
FEATURE_COLUMNS = [
    "hour_of_day",           # 3am access is unusual; business hours are normal
    "day_of_week",           # Weekend access by service accounts is suspicious
    "login_count_last_1h",   # Burst of logins = brute force or credential stuffing
    "unique_resources",      # Accessing 20 resources in 5 min = lateral movement
    "failed_ratio",          # High failure rate = brute force or misconfigured automation
]


class IsolationForestDetector(BaseDetector):
    """
    Detects anomalous access patterns using scikit-learn's Isolation Forest.

    Trains on a feature matrix built from session-level aggregates.
    Each row is one session; each column is a behavioural feature.
    Sessions that are "easy to isolate" from the rest score as anomalous.
    """

    def __init__(self) -> None:
        self._model: IsolationForest = IsolationForest(
            n_estimators=IFOREST_N_ESTIMATORS,
            contamination=IFOREST_CONTAMINATION,
            random_state=IFOREST_RANDOM_STATE,
        )
        self._trained = False
        self._train_stats: dict = {}

    @property
    def name(self) -> str:
        return "Isolation Forest Access Pattern Detector"

    def _build_feature_matrix(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Build the feature matrix from a raw auth_logs DataFrame.

        Each row in the output represents one session.
        Missing values are filled with 0 — a session with no prior logins
        in the last hour simply has login_count_last_1h = 0.
        """
        required = {"session_id", "user_id", "hour_of_day", "day_of_week",
                    "unique_resources", "failed_ratio", "login_count_last_1h",
                    "session_start"}

        # If caller passed the pre-aggregated features DataFrame (from db.py),
        # we use it directly.
        if required.issubset(df.columns):
            features = df[FEATURE_COLUMNS].fillna(0)
            return features, df

        # Otherwise fall back to basic aggregation from raw auth_logs.
        # This handles the case where get_detection_features() wasn't called.
        df = df.copy()
        df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)

        agg = df.groupby("session_id").agg(
            user_id=("user_id", "first"),
            session_start=("timestamp_utc", "min"),
            hour_of_day=("hour_of_day", "first"),
            day_of_week=("day_of_week", "first"),
            unique_resources=("resource", "nunique"),
            failed_ratio=("success", lambda x: 1 - x.mean()),
        ).reset_index()

        # login_count_last_1h requires a self-join — approximate with 0 here
        agg["login_count_last_1h"] = 0

        features = agg[FEATURE_COLUMNS].fillna(0)
        return features, agg

    def train(self, df: pd.DataFrame) -> None:
        """
        Fit the Isolation Forest on the first IFOREST_TRAIN_DAYS of data.

        We train only on the "normal" period so the model learns what
        baseline behaviour looks like. The train/test split is temporal —
        we don't randomly shuffle, because shuffling would leak future
        information into the training set (a data leakage bug).
        """
        if df.empty:
            print("  ⚠️  IsolationForest: training DataFrame is empty")
            return

        features, _ = self._build_feature_matrix(df)

        if len(features) < 10:
            print(f"  ⚠️  IsolationForest: only {len(features)} sessions in training data "
                  f"— results may be unreliable")

        self._model.fit(features)
        self._trained = True
        self._train_stats = {
            "n_samples": len(features),
            "n_features": len(FEATURE_COLUMNS),
            "contamination": IFOREST_CONTAMINATION,
        }
        print(f"  [iforest] Trained on {len(features)} sessions "
              f"({len(FEATURE_COLUMNS)} features, "
              f"contamination={IFOREST_CONTAMINATION})")

    def detect(self, df: pd.DataFrame) -> List[Detection]:
        """
        Run Isolation Forest on the test DataFrame and return anomalies.

        Sklearn's predict() returns 1 (normal) or -1 (anomaly).
        score_samples() returns raw anomaly scores (more negative = more anomalous).
        We map scores to severity: the bottom 1% of scores → HIGH.
        """
        if not self._trained:
            raise RuntimeError(
                "IsolationForestDetector.detect() called before train()"
            )

        if df.empty:
            return []

        features, meta = self._build_feature_matrix(df)

        predictions = self._model.predict(features)           # 1 or -1
        scores = self._model.score_samples(features)          # raw anomaly score

        anomaly_mask = predictions == -1
        anomaly_indices = np.where(anomaly_mask)[0]

        if len(anomaly_indices) == 0:
            return []

        # Map raw scores to severity.
        # score_samples returns negative values; more negative = more anomalous.
        # We use percentile thresholds relative to all scores in this batch.
        score_p10 = np.percentile(scores, 10)  # bottom 10% = HIGH candidates
        score_p25 = np.percentile(scores, 25)  # bottom 25% = MED candidates

        detections: List[Detection] = []

        for idx in anomaly_indices:
            row = meta.iloc[idx]
            score = float(scores[idx])

            if score <= score_p10:
                severity = "HIGH"
            elif score <= score_p25:
                severity = "MED"
            else:
                severity = "LOW"

            # Extract feature values for the alert description
            feature_vals = {col: float(features.iloc[idx][col]) for col in FEATURE_COLUMNS}

            ts = row.get("session_start", datetime.now(timezone.utc))
            if isinstance(ts, str):
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if hasattr(ts, "to_pydatetime"):
                ts = ts.to_pydatetime()
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)

            user_id = str(row.get("user_id", "unknown"))
            desc = _build_description(user_id, feature_vals, score)

            detections.append(Detection(
                detector_name=self.name,
                user_id=user_id,
                timestamp_utc=ts,
                severity=severity,
                score=round(score, 4),
                description=desc,
                features=feature_vals,
            ))

        return detections

    def explain(self) -> str:
        return """
Isolation Forest Access Pattern Detector
─────────────────────────────────────────
Trains a random forest where each tree tries to isolate individual data
points using random feature splits. Points that are isolated quickly
(require few splits) are anomalous — they live in sparse regions of the
feature space. Normal points cluster together and need many splits.

Features used:
  hour_of_day          — 3am access is unusual
  day_of_week          — weekend service account access is suspicious
  login_count_last_1h  — bursts indicate brute force or automation
  unique_resources     — rapid resource diversity = lateral movement
  failed_ratio         — high failure rate = brute force

Contamination=0.05 means the model expects ~5% of sessions to be anomalous.
This is a tunable hyperparameter — lower it to reduce false positives,
raise it if you believe you have more attacks in your data.

Train period: first 21 days. Test period: last 9 days.
"""


def _build_description(user_id: str, features: dict, score: float) -> str:
    """
    Build a human-readable alert description from the feature values.

    Isolated here so detect() stays under 40 lines.
    """
    flags = []
    if features.get("hour_of_day", 12) < 6 or features.get("hour_of_day", 12) >= 22:
        flags.append(f"off-hours access (hour {int(features['hour_of_day'])})")
    if features.get("login_count_last_1h", 0) >= 5:
        flags.append(f"{int(features['login_count_last_1h'])} logins in last hour")
    if features.get("unique_resources", 0) >= 5:
        flags.append(f"{int(features['unique_resources'])} unique resources accessed")
    if features.get("failed_ratio", 0) >= 0.5:
        flags.append(f"{features['failed_ratio']:.0%} failure rate")
    if features.get("day_of_week", 1) >= 5:
        flags.append("weekend access")

    flag_str = "; ".join(flags) if flags else "unusual access pattern"
    return (
        f"Isolation Forest flagged session by '{user_id}': {flag_str}. "
        f"Anomaly score: {score:.4f} (more negative = more anomalous)."
    )
