from datetime import datetime, timezone
from typing import Literal

from pydantic import field_validator, model_validator

from pydantic import BaseModel, ConfigDict, Field


class FraudAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transactionId: str = Field(min_length=1, max_length=100)
    accountId: str = Field(min_length=1, max_length=100)
    amount: float = Field(gt=0, allow_inf_nan=False)
    timestamp: datetime
    deviceId: str = Field(min_length=1, max_length=100)
    destinationAccountId: str = Field(min_length=1, max_length=100)
    location: str = Field(min_length=1, max_length=200)
    transactionFrequency1h: int = Field(ge=0, le=100000)


class FraudAnalysisResponse(BaseModel):
    transactionId: str
    anomalyScore: float = Field(ge=0, le=1)
    riskLevel: str
    reasons: list[str]


class MuleTransfer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transactionId: str = Field(min_length=1, max_length=100)
    fromAccountId: str = Field(min_length=1, max_length=100)
    toAccountId: str = Field(min_length=1, max_length=100)
    amount: float = Field(gt=0, allow_inf_nan=False)
    timestamp: datetime

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class MuleAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysisId: str = Field(min_length=1, max_length=100)
    sourceAccountId: str = Field(min_length=1, max_length=100)
    transfers: list[MuleTransfer] = Field(max_length=10000)

    @model_validator(mode="after")
    def transaction_ids_must_be_unique(self) -> "MuleAnalysisRequest":
        transaction_ids = [transfer.transactionId for transfer in self.transfers]
        if len(transaction_ids) != len(set(transaction_ids)):
            raise ValueError("transactionId values must be unique within an analysis")
        return self


class SuspiciousAccount(BaseModel):
    accountId: str
    riskLevel: str
    reasons: list[str]


class MuleAnalysisResponse(BaseModel):
    analysisId: str
    suspiciousAccounts: list[SuspiciousAccount]


AttackEventType = Literal[
    "LOGIN",
    "PASSWORD_RESET",
    "BENEFICIARY_ADDED",
    "HIGH_VALUE_TRANSACTION",
    "MONEY_TRANSFER",
]


class AttackAnalysisEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    eventId: str = Field(min_length=1, max_length=100)
    accountId: str = Field(min_length=1, max_length=100)
    eventType: AttackEventType
    timestamp: datetime
    deviceId: str | None = Field(default=None, max_length=100)
    deviceKnown: bool | None = None
    beneficiaryAccountId: str | None = Field(default=None, max_length=100)
    destinationAccountId: str | None = Field(default=None, max_length=100)
    amount: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    currency: str | None = Field(default=None, min_length=3, max_length=3)

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def require_event_evidence(self) -> "AttackAnalysisEvent":
        if self.eventType == "HIGH_VALUE_TRANSACTION" and self.amount is None:
            raise ValueError("HIGH_VALUE_TRANSACTION requires an amount")
        if self.eventType == "MONEY_TRANSFER":
            if self.amount is None:
                raise ValueError("MONEY_TRANSFER requires an amount")
            if not self.destinationAccountId:
                raise ValueError("MONEY_TRANSFER requires a destinationAccountId")
        return self


class MultiStepAttackAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysisId: str = Field(min_length=1, max_length=100)
    events: list[AttackAnalysisEvent] = Field(max_length=1000)
    windowMinutes: int = Field(default=1440, ge=1, le=43200)
    highValueThreshold: float = Field(default=50000, gt=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def event_ids_must_be_unique(self) -> "MultiStepAttackAnalysisRequest":
        event_ids = [event.eventId for event in self.events]
        if len(event_ids) != len(set(event_ids)):
            raise ValueError("eventId values must be unique within an analysis")
        return self


class AttackSequenceStep(BaseModel):
    step: str
    eventId: str
    eventType: AttackEventType
    timestamp: datetime
    evidence: list[str]


class AttackTimelineRecord(BaseModel):
    eventId: str
    accountId: str
    eventType: AttackEventType
    timestamp: datetime
    details: list[str]
    matchedStep: str | None = None


class AccountAttackSequence(BaseModel):
    accountId: str
    status: Literal["SUSPICIOUS_PATTERN", "INCOMPLETE", "NO_PATTERN"]
    anomalyScore: float = Field(ge=0, le=1)
    riskLevel: Literal["LOW", "MEDIUM", "HIGH"]
    involvedAccounts: list[str]
    matchedSteps: list[AttackSequenceStep]
    missingSteps: list[str]
    reasons: list[str]


class MultiStepAttackAnalysisResponse(BaseModel):
    analysisId: str
    detected: bool
    anomalyScore: float = Field(ge=0, le=1)
    riskLevel: Literal["LOW", "MEDIUM", "HIGH"]
    sequences: list[AccountAttackSequence]
    timeline: list[AttackTimelineRecord]
