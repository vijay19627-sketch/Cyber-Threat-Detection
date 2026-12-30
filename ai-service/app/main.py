from fastapi import FastAPI

from app.attack import analyze_multistep_attack
from app.model import analyze
from app.mule import analyze_mule_activity
from app.schemas import (
    MultiStepAttackAnalysisRequest,
    MultiStepAttackAnalysisResponse,
    FraudAnalysisRequest,
    FraudAnalysisResponse,
    MuleAnalysisRequest,
    MuleAnalysisResponse,
)

app = FastAPI(title="AI Cyber Threat Detection Service", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "UP", "service": "ai-service"}


@app.post("/ai/fraud/analyze", response_model=FraudAnalysisResponse)
def analyze_fraud(request: FraudAnalysisRequest) -> FraudAnalysisResponse:
    score, risk, reasons = analyze(
        amount=request.amount,
        frequency=request.transactionFrequency1h,
        hour_utc=request.timestamp.hour,
    )
    return FraudAnalysisResponse(
        transactionId=request.transactionId,
        anomalyScore=score,
        riskLevel=risk,
        reasons=reasons,
    )


@app.post("/ai/mule/analyze", response_model=MuleAnalysisResponse)
def analyze_mule(request: MuleAnalysisRequest) -> MuleAnalysisResponse:
    return MuleAnalysisResponse(
        analysisId=request.analysisId,
        suspiciousAccounts=analyze_mule_activity(request),
    )


@app.post(
    "/ai/attack/multistep/analyze",
    response_model=MultiStepAttackAnalysisResponse,
)
def analyze_attack_sequence(
    request: MultiStepAttackAnalysisRequest,
) -> MultiStepAttackAnalysisResponse:
    return analyze_multistep_attack(request)
