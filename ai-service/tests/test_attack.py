import unittest
from datetime import datetime, timedelta, timezone

from pydantic import ValidationError

from app.attack import analyze_multistep_attack
from app.schemas import MultiStepAttackAnalysisRequest


BASE_TIME = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)


def event(event_id: str, event_type: str, offset: int, **values: object) -> dict:
    return {
        "eventId": event_id,
        "accountId": "ACC001",
        "eventType": event_type,
        "timestamp": (BASE_TIME + timedelta(minutes=offset)).isoformat(),
        **values,
    }


def request(events: list[dict], **values: object) -> MultiStepAttackAnalysisRequest:
    return MultiStepAttackAnalysisRequest(
        analysisId="ATTACK_TEST_001",
        events=events,
        **values,
    )


class MultiStepAttackTests(unittest.TestCase):
    def test_complete_ordered_sequence_is_high_and_keeps_evidence(self) -> None:
        events = [
            event("EVT-5", "MONEY_TRANSFER", 40, amount=76000, currency="INR", destinationAccountId="ACC009"),
            event("EVT-2", "PASSWORD_RESET", 10),
            event("EVT-4", "HIGH_VALUE_TRANSACTION", 30, amount=75000, currency="INR"),
            event("EVT-1", "LOGIN", 0, deviceKnown=False, deviceId="DEV-NEW"),
            event("EVT-3", "BENEFICIARY_ADDED", 20, beneficiaryAccountId="ACC009"),
        ]

        result = analyze_multistep_attack(request(events))

        self.assertTrue(result.detected)
        self.assertEqual(result.riskLevel, "HIGH")
        self.assertGreaterEqual(result.anomalyScore, 0.90)
        self.assertEqual(result.sequences[0].status, "SUSPICIOUS_PATTERN")
        self.assertEqual(result.sequences[0].riskLevel, "HIGH")
        self.assertEqual(
            [record.eventId for record in result.timeline],
            ["EVT-1", "EVT-2", "EVT-3", "EVT-4", "EVT-5"],
        )
        self.assertEqual(result.sequences[0].involvedAccounts, ["ACC001", "ACC009"])
        self.assertEqual(result.timeline[-1].matchedStep, "MONEY_TRANSFER")
        self.assertIn("not confirmation of an attack", " ".join(result.sequences[0].reasons))

    def test_incomplete_authentication_activity_keeps_only_recorded_steps(self) -> None:
        result = analyze_multistep_attack(
            request(
                [
                    event("EVT-1", "LOGIN", 0, deviceKnown=False),
                    event("EVT-2", "PASSWORD_RESET", 8),
                ]
            )
        )

        self.assertGreaterEqual(result.anomalyScore, 0.0)
        self.assertLessEqual(result.anomalyScore, 1.0)
        self.assertEqual(
            result.sequences[0].missingSteps,
            ["BENEFICIARY_ADDITION", "HIGH_VALUE_TRANSACTION", "MONEY_TRANSFER"],
        )
        self.assertEqual(len(result.timeline), 2)
        self.assertEqual(len(result.sequences[0].matchedSteps), 2)

    def test_chronology_rule_does_not_change_isolation_forest_score(self) -> None:
        ordered_events = [
            event("EVT-1", "LOGIN", 0, deviceKnown=False),
            event("EVT-2", "PASSWORD_RESET", 8),
            event("EVT-3", "BENEFICIARY_ADDED", 12, beneficiaryAccountId="ACC009"),
        ]
        ordered = analyze_multistep_attack(
            request(
                ordered_events
            )
        )
        reordered = analyze_multistep_attack(
            request(
                [
                    event("EVT-1", "LOGIN", 0, deviceKnown=False),
                    event("EVT-2", "PASSWORD_RESET", 12),
                    event("EVT-3", "BENEFICIARY_ADDED", 8, beneficiaryAccountId="ACC009"),
                ]
            )
        )

        self.assertEqual(ordered.anomalyScore, reordered.anomalyScore)
        self.assertEqual(ordered.riskLevel, reordered.riskLevel)
        self.assertEqual(len(ordered.sequences[0].matchedSteps), 3)
        self.assertLess(len(reordered.sequences[0].matchedSteps), 3)
        self.assertTrue(any("did not determine" in reason for reason in ordered.sequences[0].reasons))

    def test_synthetic_normal_sequence_scores_below_anomalous_sequence(self) -> None:
        normal = analyze_multistep_attack(
            request(
                [
                    event("NORMAL-1", "LOGIN", 0, deviceKnown=True),
                    event("NORMAL-2", "HIGH_VALUE_TRANSACTION", 60, amount=3200, currency="INR"),
                    event("NORMAL-3", "HIGH_VALUE_TRANSACTION", 240, amount=4300, currency="INR"),
                    event("NORMAL-4", "LOGIN", 480, deviceKnown=True),
                ]
            )
        )
        anomalous = analyze_multistep_attack(
            request(
                [
                    event("ATTACK-1", "LOGIN", 0, deviceKnown=False),
                    event("ATTACK-2", "PASSWORD_RESET", 10),
                    event("ATTACK-3", "BENEFICIARY_ADDED", 20, beneficiaryAccountId="ACC009"),
                    event("ATTACK-4", "HIGH_VALUE_TRANSACTION", 30, amount=75000, currency="INR"),
                    event("ATTACK-5", "MONEY_TRANSFER", 40, amount=76000, currency="INR", destinationAccountId="ACC009"),
                ]
            )
        )

        self.assertLess(normal.anomalyScore, 0.70)
        self.assertEqual(normal.riskLevel, "LOW")
        self.assertGreater(anomalous.anomalyScore, normal.anomalyScore)
        self.assertGreaterEqual(anomalous.anomalyScore, 0.90)

    def test_low_amount_transaction_does_not_match_high_value_stage(self) -> None:
        result = analyze_multistep_attack(
            request(
                [
                    event("EVT-1", "LOGIN", 0, deviceKnown=True),
                    event("EVT-2", "HIGH_VALUE_TRANSACTION", 5, amount=1000, currency="INR"),
                ]
            )
        )

        self.assertNotIn("HIGH_VALUE_TRANSACTION", [step.step for step in result.sequences[0].matchedSteps])
        self.assertIn("below the configured", result.timeline[1].details[-1])

    def test_events_from_different_accounts_do_not_form_one_sequence(self) -> None:
        login = event("EVT-1", "LOGIN", 0, deviceKnown=False)
        reset = event("EVT-2", "PASSWORD_RESET", 5)
        reset["accountId"] = "ACC002"
        beneficiary = event("EVT-3", "BENEFICIARY_ADDED", 10, beneficiaryAccountId="ACC009")

        result = analyze_multistep_attack(request([login, reset, beneficiary]))

        self.assertEqual(len(result.sequences), 2)
        self.assertTrue(all(len(sequence.matchedSteps) < 3 for sequence in result.sequences))

    def test_events_outside_the_configured_window_do_not_complete_pattern(self) -> None:
        events = [
            event("EVT-1", "LOGIN", 0, deviceKnown=False),
            event("EVT-2", "PASSWORD_RESET", 10),
            event("EVT-3", "BENEFICIARY_ADDED", 70),
            event("EVT-4", "HIGH_VALUE_TRANSACTION", 1500, amount=90000),
            event("EVT-5", "MONEY_TRANSFER", 1510, amount=90000, destinationAccountId="ACC009"),
        ]

        result = analyze_multistep_attack(request(events, windowMinutes=60))

        self.assertLess(len(result.sequences[0].matchedSteps), 5)

    def test_duplicate_event_ids_and_invalid_transfer_are_rejected(self) -> None:
        repeated = event("EVT-1", "LOGIN", 0, deviceKnown=False)
        with self.assertRaises(ValidationError):
            request([repeated, repeated.copy()])
        with self.assertRaises(ValidationError):
            request([event("EVT-2", "MONEY_TRANSFER", 1, amount=10)])

    def test_timezone_is_required(self) -> None:
        invalid = event("EVT-1", "LOGIN", 0, deviceKnown=False)
        invalid["timestamp"] = "2026-12-28T10:00:00"
        with self.assertRaises(ValidationError):
            request([invalid])


if __name__ == "__main__":
    unittest.main()
