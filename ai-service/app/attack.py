"""Explainable rules for reviewing multi-step account attack patterns."""

from collections import defaultdict
from datetime import timedelta

from app.attack_model import score_sequence
from app.schemas import (
    AccountAttackSequence,
    AttackAnalysisEvent,
    AttackSequenceStep,
    AttackTimelineRecord,
    MultiStepAttackAnalysisRequest,
    MultiStepAttackAnalysisResponse,
)

STEPS = (
    "UNKNOWN_DEVICE_LOGIN",
    "PASSWORD_RESET",
    "BENEFICIARY_ADDITION",
    "HIGH_VALUE_TRANSACTION",
    "MONEY_TRANSFER",
)


def _step_for_event(
    event: AttackAnalysisEvent, high_value_threshold: float
) -> str | None:
    if event.eventType == "LOGIN" and event.deviceKnown is False:
        return "UNKNOWN_DEVICE_LOGIN"
    if event.eventType == "PASSWORD_RESET":
        return "PASSWORD_RESET"
    if event.eventType == "BENEFICIARY_ADDED":
        return "BENEFICIARY_ADDITION"
    if (
        event.eventType == "HIGH_VALUE_TRANSACTION"
        and event.amount is not None
        and event.amount >= high_value_threshold
    ):
        return "HIGH_VALUE_TRANSACTION"
    if event.eventType == "MONEY_TRANSFER" and event.destinationAccountId:
        return "MONEY_TRANSFER"
    return None


def _event_details(event: AttackAnalysisEvent, threshold: float) -> list[str]:
    details: list[str] = []
    if event.eventType == "LOGIN":
        details.append("Login event recorded.")
        if event.deviceKnown is False:
            details.append("The submitted record marks the device as unknown.")
        elif event.deviceKnown is True:
            details.append("The submitted record marks the device as known.")
        if event.deviceId:
            details.append(f"Device ID: {event.deviceId}.")
    elif event.eventType == "PASSWORD_RESET":
        details.append("Password reset event recorded.")
    elif event.eventType == "BENEFICIARY_ADDED":
        details.append("Beneficiary addition event recorded.")
        if event.beneficiaryAccountId:
            details.append(f"Beneficiary account: {event.beneficiaryAccountId}.")
    elif event.eventType == "HIGH_VALUE_TRANSACTION":
        amount = f"{event.amount:,.2f} {event.currency or ''}".strip()
        details.append(f"Transaction amount recorded: {amount}.")
        if event.amount is not None and event.amount >= threshold:
            details.append(f"Amount meets the configured high-value threshold of {threshold:,.2f}.")
        else:
            details.append(f"Amount is below the configured high-value threshold of {threshold:,.2f}.")
    elif event.eventType == "MONEY_TRANSFER":
        amount = f"{event.amount:,.2f} {event.currency or ''}".strip()
        details.append(
            f"Transfer of {amount} recorded to account {event.destinationAccountId}."
        )
    return details


def _best_ordered_match(
    events: list[AttackAnalysisEvent], request: MultiStepAttackAnalysisRequest
) -> list[tuple[str, AttackAnalysisEvent]]:
    window = timedelta(minutes=request.windowMinutes)
    candidates: list[list[tuple[str, AttackAnalysisEvent]]] = []

    for start_index, start_event in enumerate(events):
        start_step = _step_for_event(start_event, request.highValueThreshold)
        if start_step is None:
            continue

        matched = [(start_step, start_event)]
        last_step_index = STEPS.index(start_step)
        start_time = start_event.timestamp

        for event in events[start_index + 1 :]:
            if event.timestamp - start_time > window:
                break
            step = _step_for_event(event, request.highValueThreshold)
            if step is None:
                continue
            step_index = STEPS.index(step)
            if step_index > last_step_index:
                matched.append((step, event))
                last_step_index = step_index

        candidates.append(matched)

    if not candidates:
        return []
    return max(candidates, key=lambda candidate: (len(candidate), -STEPS.index(candidate[0][0])))


def analyze_multistep_attack(
    request: MultiStepAttackAnalysisRequest,
) -> MultiStepAttackAnalysisResponse:
    """Correlate only submitted events, grouped by account and ordered by time."""
    grouped: dict[str, list[AttackAnalysisEvent]] = defaultdict(list)
    for event in request.events:
        grouped[event.accountId].append(event)

    sequences: list[AccountAttackSequence] = []
    matched_stage_by_event: dict[str, str] = {}

    for account_id in sorted(grouped):
        account_events = sorted(grouped[account_id], key=lambda event: event.timestamp)
        matched = _best_ordered_match(account_events, request)
        matched_names = {step for step, _ in matched}
        missing = [step for step in STEPS if step not in matched_names]
        anomaly_score, risk, reasons = score_sequence(
            account_events, request.windowMinutes
        )
        status = (
            "SUSPICIOUS_PATTERN"
            if risk != "LOW"
            else "INCOMPLETE"
            if matched and missing
            else "NO_PATTERN"
        )
        if matched:
            reasons.append(
                f"Supplementary chronology check matched {len(matched)} of five stage types in order; this check did not determine the model score or risk level."
            )
        if status == "SUSPICIOUS_PATTERN":
            reasons.append(
                "This is an anomaly indicator, not confirmation of an attack."
            )

        involved_accounts = {account_id}
        matched_records: list[AttackSequenceStep] = []
        for step, event in matched:
            matched_stage_by_event[event.eventId] = step
            for related_id in (event.beneficiaryAccountId, event.destinationAccountId):
                if related_id:
                    involved_accounts.add(related_id)
            matched_records.append(
                AttackSequenceStep(
                    step=step,
                    eventId=event.eventId,
                    eventType=event.eventType,
                    timestamp=event.timestamp,
                    evidence=_event_details(event, request.highValueThreshold),
                )
            )

        sequences.append(
            AccountAttackSequence(
                accountId=account_id,
                status=status,
                anomalyScore=anomaly_score,
                riskLevel=risk,
                involvedAccounts=sorted(involved_accounts),
                matchedSteps=matched_records,
                missingSteps=missing,
                reasons=reasons,
            )
        )

    overall_score = max(
        (sequence.anomalyScore for sequence in sequences), default=0.0
    )
    overall_risk = max(
        (sequence.riskLevel for sequence in sequences),
        key={"LOW": 0, "MEDIUM": 1, "HIGH": 2}.get,
        default="LOW",
    )
    timeline = [
        AttackTimelineRecord(
            eventId=event.eventId,
            accountId=event.accountId,
            eventType=event.eventType,
            timestamp=event.timestamp,
            details=_event_details(event, request.highValueThreshold),
            matchedStep=matched_stage_by_event.get(event.eventId),
        )
        for event in sorted(request.events, key=lambda item: item.timestamp)
    ]

    return MultiStepAttackAnalysisResponse(
        analysisId=request.analysisId,
        detected=any(sequence.riskLevel != "LOW" for sequence in sequences),
        anomalyScore=overall_score,
        riskLevel=overall_risk,
        sequences=sequences,
        timeline=timeline,
    )
