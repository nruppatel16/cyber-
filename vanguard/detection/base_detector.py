"""
Abstract base class for all Vanguard detectors.

Why an abstract base class?
  - Forces every detector to implement the same interface (train/detect/explain)
  - The CLI can call any detector without knowing which one it is
  - Makes unit testing easier: mock the interface, test behaviours independently
  - Mirrors how production detection engines work (each rule/model is a plugin)

This is the Strategy pattern: the algorithm (Z-score vs Isolation Forest)
is encapsulated in a class that satisfies a common interface. Swapping
detectors means changing one line in cli.py, not rewriting the pipeline.
"""

from abc import ABC, abstractmethod
from typing import List
import pandas as pd
import json
from datetime import datetime

from vanguard.ingestion.schema import Detection


class BaseDetector(ABC):
    """
    Every detector in Vanguard inherits from this class.

    Concrete subclasses must implement: train, detect, explain.
    The base class provides: to_json, summary.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable name for this detector (used in output and alerts)."""
        ...

    @abstractmethod
    def train(self, df: pd.DataFrame) -> None:
        """
        Fit the detector on historical data.

        Args:
            df: DataFrame of normalised log records for the training period.
                Expected columns depend on the detector but always include
                user_id, timestamp_utc, hour_of_day, day_of_week.
        """
        ...

    @abstractmethod
    def detect(self, df: pd.DataFrame) -> List[Detection]:
        """
        Run detection on a DataFrame and return a list of anomalies found.

        Args:
            df: DataFrame of normalised log records to evaluate.

        Returns:
            List of Detection objects. Empty list if nothing anomalous found.
        """
        ...

    @abstractmethod
    def explain(self) -> str:
        """
        Return a plain-English explanation of how this detector works.

        This method exists because I should be able to explain my own code.
        It also serves as built-in documentation for the report command.
        """
        ...

    def to_json(self, detections: List[Detection]) -> str:
        """Serialise a list of detections to a JSON string."""
        return json.dumps(
            [d.to_dict() for d in detections],
            indent=2,
            default=str,
        )

    def summary(self, detections: List[Detection]) -> str:
        """Return a one-paragraph text summary of detection results."""
        if not detections:
            return f"  ✅ {self.name}: No anomalies detected."

        severity_counts = {"HIGH": 0, "MED": 0, "LOW": 0}
        for d in detections:
            severity_counts[d.severity] = severity_counts.get(d.severity, 0) + 1

        lines = [f"  🚨 {self.name}: {len(detections)} anomalies detected"]
        for sev, count in severity_counts.items():
            if count:
                lines.append(f"     {sev}: {count}")
        return "\n".join(lines)
