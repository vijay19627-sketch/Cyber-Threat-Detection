"""Separate Isolation Forest model for multi-step sequence anomalies."""

from dataclasses import dataclass
from functools import lru_cache

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler

from app.schemas import AttackAnalysisEvent

FEATURES = (
    "login_frequency",
    "unknown_device_activity",
    "password_reset_occurrence",
    "beneficiary_addition_count",
    "transaction_frequency",
    "log_max_transaction_amount",
    "log_total_transaction_amount",
    "log_mean_event_gap_minutes",
    "log_min_event_gap_minutes",
    "money_transfer_count",
    "log_money_transfer_amount",
)


@dataclass(frozen=True)
class AttackModel:
    detector: Pipeline
    reference_scores: np.ndarray
    feature_quantiles: dict[str, tuple[float, float, float]]


def _synthetic_normal_sequences(
    rows: int = 6000, seed: int = 20261229
) -> np.ndarray:
    """Build reproducible feature rows for routine 24-hour banking activity."""
    rng = np.random.default_rng(seed)
    login_count = rng.poisson(1.25, size=rows)
    unknown_devices = rng.binomial(login_count, 0.008)
    password_reset = rng.binomial(1, 0.025, size=rows)
    beneficiaries = rng.poisson(0.04, size=rows)
    transaction_count = rng.poisson(2.1, size=rows)
    transfer_count = rng.poisson(0.20, size=rows)

    max_transaction = np.zeros(rows, dtype=float)
    total_transaction = np.zeros(rows, dtype=float)
    transfer_amount = np.zeros(rows, dtype=float)
    mean_gap = np.zeros(rows, dtype=float)
    min_gap = np.zeros(rows, dtype=float)

    for index in range(rows):
        amounts = rng.lognormal(mean=8.1, sigma=0.85, size=transaction_count[index])
        transfers = rng.lognormal(mean=7.8, sigma=0.9, size=transfer_count[index])
        all_amounts = np.concatenate((amounts, transfers))
        if all_amounts.size:
            max_transaction[index] = float(np.max(all_amounts))
            total_transaction[index] = float(np.sum(all_amounts))
        if transfers.size:
            transfer_amount[index] = float(np.sum(transfers))

        event_count = (
            login_count[index]
            + password_reset[index]
            + beneficiaries[index]
            + transaction_count[index]
            + transfer_count[index]
        )
        if event_count > 1:
            gaps = rng.lognormal(mean=np.log(150.0), sigma=0.8, size=event_count - 1)
            mean_gap[index] = float(np.mean(gaps))
            min_gap[index] = float(np.min(gaps))

    return np.column_stack(
        (
            login_count,
            unknown_devices,
            password_reset,
            beneficiaries,
            transaction_count + transfer_count,
            np.log1p(max_transaction),
            np.log1p(total_transaction),
            np.log1p(mean_gap),
            np.log1p(min_gap),
            transfer_count,
            np.log1p(transfer_amount),
        )
    ).astype(float)


@lru_cache(maxsize=1)
def get_attack_model() -> AttackModel:
    """Fit an independent deterministic model and retain its normal baseline."""
    training = _synthetic_normal_sequences()
    detector = make_pipeline(
        StandardScaler(),
        IsolationForest(
            n_estimators=250,
            contamination=0.04,
            random_state=20261229,
            n_jobs=1,
        ),
    )
    detector.fit(training)
    reference_scores = detector.score_samples(training)

    feature_quantiles: dict[str, tuple[float, float, float]] = {}
    for index, name in enumerate(FEATURES):
        low, usual, high = np.quantile(training[:, index], [0.01, 0.95, 0.99])
        feature_quantiles[name] = (float(low), float(usual), float(high))

    return AttackModel(detector, reference_scores, feature_quantiles)


def sequence_features(
    events: list[AttackAnalysisEvent], window_minutes: int
) -> dict[str, float]:
    """Convert one account's recent records to the model's fixed feature set."""
    ordered = sorted(events, key=lambda event: event.timestamp)
    if ordered:
        cutoff = ordered[-1].timestamp.timestamp() - window_minutes * 60
        ordered = [event for event in ordered if event.timestamp.timestamp() >= cutoff]

    daily_scale = 1440.0 / window_minutes
    logins = [event for event in ordered if event.eventType == "LOGIN"]
    transactions = [
        event
        for event in ordered
        if event.eventType in {"HIGH_VALUE_TRANSACTION", "MONEY_TRANSFER"}
        and event.amount is not None
    ]
    transfers = [event for event in ordered if event.eventType == "MONEY_TRANSFER"]
    amounts = [event.amount for event in transactions if event.amount is not None]
    transfer_amounts = [event.amount for event in transfers if event.amount is not None]
    gaps = [
        max(0.0, (later.timestamp - earlier.timestamp).total_seconds() / 60.0)
        for earlier, later in zip(ordered, ordered[1:])
    ]
    min_gap = min(gaps, default=0.0)
    mean_gap = float(np.mean(gaps)) if gaps else 0.0

    return {
        "login_frequency": len(logins) * daily_scale,
        "unknown_device_activity": sum(event.deviceKnown is False for event in logins) * daily_scale,
        "password_reset_occurrence": float(any(event.eventType == "PASSWORD_RESET" for event in ordered)),
        "beneficiary_addition_count": sum(event.eventType == "BENEFICIARY_ADDED" for event in ordered) * daily_scale,
        "transaction_frequency": len(transactions) * daily_scale,
        "log_max_transaction_amount": float(np.log1p(max(amounts, default=0.0))),
        "log_total_transaction_amount": float(np.log1p(sum(amounts))),
        "log_mean_event_gap_minutes": float(np.log1p(mean_gap)),
        "log_min_event_gap_minutes": float(np.log1p(min_gap)),
        "money_transfer_count": len(transfers) * daily_scale,
        "log_money_transfer_amount": float(np.log1p(sum(transfer_amounts))),
    }


def score_sequence(
    events: list[AttackAnalysisEvent], window_minutes: int
) -> tuple[float, str, list[str]]:
    """Return an empirical Isolation Forest tail score and feature evidence."""
    features = sequence_features(events, window_minutes)
    model = get_attack_model()
    values = np.array([[features[name] for name in FEATURES]], dtype=float)
    raw_score = float(model.detector.score_samples(values)[0])

    # score_samples is higher for ordinary points. The fraction of synthetic
    # normal scores greater than this value is a bounded empirical anomaly tail.
    reference = model.reference_scores
    anomaly_score = float((np.count_nonzero(reference >= raw_score) + 1) / (len(reference) + 2))
    risk = "HIGH" if anomaly_score >= 0.90 else "MEDIUM" if anomaly_score >= 0.70 else "LOW"

    reasons = [
        f"Isolation Forest anomaly score {anomaly_score:.3f} from the synthetic normal-sequence baseline; the score is a ranking signal, not an attack probability."
    ]
    _, _, q99 = model.feature_quantiles["login_frequency"]
    if features["login_frequency"] > q99:
        reasons.append(
            f"Login frequency ({features['login_frequency']:.2f} per 24 hours) exceeds the synthetic baseline's 99th percentile ({q99:.2f})."
        )
    q_low, _, _ = model.feature_quantiles["unknown_device_activity"]
    if features["unknown_device_activity"] > q_low:
        reasons.append(
            f"Unknown-device activity ({features['unknown_device_activity']:.2f} per 24 hours) is above the synthetic baseline's 1st-percentile boundary ({q_low:.2f})."
        )
    if features["password_reset_occurrence"] > 0:
        reasons.append("A password reset is present in the submitted account window.")
    if features["beneficiary_addition_count"] > 0:
        reasons.append(
            f"New beneficiary activity ({features['beneficiary_addition_count']:.2f} per 24 hours) is present in the submitted account window."
        )
    _, _, amount_q99 = model.feature_quantiles["log_max_transaction_amount"]
    if features["log_max_transaction_amount"] > amount_q99:
        reasons.append("The maximum recorded transaction amount is above the synthetic baseline's 99th percentile.")
    _, _, total_q99 = model.feature_quantiles["log_total_transaction_amount"]
    if features["log_total_transaction_amount"] > total_q99:
        reasons.append("The total recorded transaction amount is above the synthetic baseline's 99th percentile.")

    gap_low, _, gap_high = model.feature_quantiles["log_mean_event_gap_minutes"]
    if features["log_mean_event_gap_minutes"] and (
        features["log_mean_event_gap_minutes"] < gap_low
        or features["log_mean_event_gap_minutes"] > gap_high
    ):
        reasons.append("The mean time gap between recorded events is outside the synthetic baseline's 1st–99th percentile range.")
    min_gap_low, _, _ = model.feature_quantiles["log_min_event_gap_minutes"]
    if features["log_min_event_gap_minutes"] and features["log_min_event_gap_minutes"] < min_gap_low:
        reasons.append("The shortest gap between recorded events is below the synthetic baseline's 1st percentile.")

    _, _, transfer_count_q99 = model.feature_quantiles["money_transfer_count"]
    if features["money_transfer_count"] > transfer_count_q99:
        reasons.append("Money-transfer frequency is above the synthetic baseline's 99th percentile.")
    _, _, transfer_amount_q99 = model.feature_quantiles["log_money_transfer_amount"]
    if features["log_money_transfer_amount"] > transfer_amount_q99:
        reasons.append("Total money-transfer amount is above the synthetic baseline's 99th percentile.")

    return round(anomaly_score, 4), risk, reasons
