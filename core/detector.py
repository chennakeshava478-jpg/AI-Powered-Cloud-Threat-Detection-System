"""Combines the trained models and the rules into one verdict for each event."""
import json
import threading

import joblib
import numpy as np
import pandas as pd

from core.config import ATTACKS, LOG_COLUMNS, MODEL_FILE, PLACES, REQUIRED_COLUMNS, severity
from core.features import FEATURES, FeatureBuilder
from core.rules import check_rules


def clean_logs(df: pd.DataFrame) -> pd.DataFrame:
    """Validate raw logs and fill in optional columns. Raises ValueError with a clear message."""
    df = df.rename(columns=lambda c: str(c).strip().lower())
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required column(s): {', '.join(missing)}")
    if df.empty:
        raise ValueError("The log file has no rows")
    df = df.reindex(columns=LOG_COLUMNS).copy()
    times = pd.to_datetime(df["timestamp"], errors="coerce", utc=True, format="mixed")
    if times.isna().any():
        raise ValueError(f"{int(times.isna().sum())} row(s) have a timestamp that cannot be read")
    df["timestamp"] = times.dt.tz_localize(None).astype("datetime64[us]")
    for col in ["user", "source_ip", "event_name"]:
        if df[col].isna().any():
            raise ValueError(f"Column '{col}' has empty values")
        df[col] = df[col].astype(str).str.strip()
    status = df["status"].astype(str).str.strip().str.lower()
    allowed = {"success": "Success", "failure": "Failure", "failed": "Failure", "denied": "Failure"}
    if not status.isin(allowed).all():
        raise ValueError("Column 'status' must contain only Success or Failure")
    df["status"] = status.map(allowed)
    guess = pd.Series(np.where(df["user"].str.startswith("svc-"), "service", "human"), index=df.index)
    df["user_type"] = df["user_type"].astype(object).where(df["user_type"].notna(), guess).astype(str)
    for col in ["country", "city", "service"]:
        df[col] = df[col].astype(object).where(df[col].notna(), "Unknown").astype(str)
    for i, col in [(1, "lat"), (2, "lon")]:
        known = df["country"].map({c: p[i] for c, p in PLACES.items()})
        df[col] = pd.to_numeric(df[col], errors="coerce").astype(float).fillna(known.astype(float))
    df["data_mb"] = pd.to_numeric(df["data_mb"], errors="coerce").astype(float).fillna(0).clip(lower=0)
    truthy = {"1", "1.0", "true", "yes"}
    df["mfa_used"] = df["mfa_used"].astype(str).str.strip().str.lower().isin(truthy).astype(int)
    return df.sort_values("timestamp", kind="stable").reset_index(drop=True)


class Detector:
    def __init__(self, forest, isolation, normal_scores, threshold, baseline: FeatureBuilder):
        self.forest, self.isolation = forest, isolation
        self.normal_scores = np.sort(normal_scores)
        self.threshold, self.base = threshold, baseline
        self.live = baseline.baseline()
        self.lock = threading.Lock()

    @classmethod
    def load(cls, path=MODEL_FILE):
        return cls(**joblib.load(path))

    def anomaly(self, X) -> np.ndarray:
        """0 = ordinary, 1 = stranger than all normal training events (Isolation Forest)."""
        scores = self.isolation.score_samples(X)
        stranger_than = 1 - np.searchsorted(self.normal_scores, scores) / len(self.normal_scores)
        return np.clip((stranger_than - 0.9) / 0.1, 0, 1)

    def score(self, logs: pd.DataFrame, live: bool = False) -> pd.DataFrame:
        """Classify cleaned logs. live=True remembers the events for the next call."""
        if live:
            with self.lock:
                X = self.live.transform(logs)
        else:
            X = self.base.baseline().transform(logs)
        proba = self.forest.predict_proba(X)
        classes = list(self.forest.classes_)
        normal = classes.index("Normal")
        suspicious = 1 - proba[:, normal]
        attack_proba = proba.copy()
        attack_proba[:, normal] = -1
        best = attack_proba.argmax(axis=1)
        unusual = self.anomaly(X)

        results = []
        for i, f in enumerate(X.to_dict("records")):
            hits = check_rules(f)
            flagged = bool(suspicious[i] >= self.threshold)
            kind = classes[best[i]] if flagged else "Normal"
            impact = ATTACKS[kind]["impact"] if flagged else 0
            risk = 100 * (0.5 * suspicious[i] + 0.3 * impact + 0.1 * unusual[i]
                          + 0.1 * (hits[0][0] if hits else 0))
            reasons = [text for _, text in hits]
            if flagged and not reasons:
                reasons = ["The overall mix of activity matches a learned attack pattern"]
            results.append({
                "verdict": "Suspicious" if flagged else "Normal", "attack_type": kind,
                "confidence": round(float(suspicious[i] if flagged else 1 - suspicious[i]), 3),
                "attack_probability": round(float(suspicious[i]), 4),
                "anomaly_score": round(float(unusual[i]), 3), "risk_score": round(risk, 1),
                "severity": severity(risk) if flagged else "None", "reasons": json.dumps(reasons)})
        return pd.concat([logs[LOG_COLUMNS], pd.DataFrame(results, index=logs.index)], axis=1)
