"""Isolation Forest model trained on deterministic synthetic normal activity."""

from functools import lru_cache

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


FEATURES = ("log_amount", "frequency_1h", "hour_utc")


def _training_data() -> pd.DataFrame:
    """Return reproducible synthetic transaction data representing routine activity."""
    rng = np.random.default_rng(20261228)
    rows = 6000
    amounts = rng.lognormal(mean=4.1, sigma=1.0, size=rows)
    frequencies = np.clip(rng.poisson(lam=1.8, size=rows), 0, 12)
    hours = rng.integers(0, 24, size=rows)
    return pd.DataFrame({
        "log_amount": np.log1p(amounts),
        "frequency_1h": frequencies.astype(float),
        "hour_utc": hours.astype(float),
    })


@lru_cache(maxsize=1)
def get_model() -> tuple[IsolationForest, np.ndarray]:
    data = _training_data()
    model = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=20261228,
        n_jobs=1,
    )
    model.fit(data.loc[:, FEATURES])
    # score_samples is higher for routine points. Calibrate against the
    # synthetic training distribution so tail observations approach, but do
    # not instantly saturate at, 1.0. The inter-quantile scale is robust to
    # outliers in the training scores.
    reference = model.score_samples(data.loc[:, FEATURES])
    center = float(np.median(reference))
    lower, upper = np.quantile(reference, [0.05, 0.95])
    scale = max(float(upper - lower) / 4.0, 1e-6)
    return model, np.array([center, scale])


def analyze(amount: float, frequency: int, hour_utc: int) -> tuple[float, str, list[str]]:
    model, reference = get_model()
    values = pd.DataFrame([{
        "log_amount": np.log1p(amount),
        "frequency_1h": float(frequency),
        "hour_utc": float(hour_utc),
    }], columns=FEATURES)
    raw_score = float(model.score_samples(values)[0])
    # A logistic map preserves ordering and remains strictly inside (0, 1),
    # including for observations outside the training score range.
    center, scale = reference
    z = float(np.clip((center - raw_score) / scale, -40.0, 40.0))
    score = float(1.0 / (1.0 + np.exp(-z)))

    reasons: list[str] = []
    if frequency >= 6:
        reasons.append("Unusual transaction frequency")
    if amount >= 50000:
        reasons.append("Unusual transaction amount")
    if hour_utc < 5 or hour_utc >= 22:
        reasons.append("Unusual transaction time")
    if not reasons and score >= 0.8:
        reasons.append("Unusual transaction pattern")

    risk = "HIGH" if score >= 0.9 else "MEDIUM" if score >= 0.7 else "LOW"
    return round(score, 4), risk, reasons
