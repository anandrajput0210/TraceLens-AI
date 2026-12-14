import os
import logging
from collections import defaultdict
from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.auth.dependencies import require_scope
from app.core.clock import SystemClock

from app.services.ai_service import explain_finding


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/ai",
    tags=["AI"],
)


class AIFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = Field(default=None, max_length=32)
    rule_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=255)
    category: str | None = Field(default=None, max_length=64)
    file: str | None = Field(default=None, max_length=2048)
    line: int | None = Field(default=None, ge=1, le=1000000)
    evidence: str | None = Field(default=None, max_length=2048)
    base_severity: str | None = Field(default=None, max_length=32)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    environment: str | None = Field(default=None, max_length=32)
    environment_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    exposure: str | None = Field(default=None, max_length=32)
    exposure_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    reachability: str | None = Field(default=None, max_length=32)
    context_score: float | None = Field(default=None, ge=0.0, le=100.0)
    risk_level: str | None = Field(default=None, max_length=32)
    risk_path: list[str] = Field(default_factory=list, max_length=100)


class AIExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: AIFinding


AI_USAGE: dict[tuple[str, date], int] = defaultdict(int)


@router.post("/explain")
def explain(request: AIExplainRequest, principal=Depends(require_scope("ai"))):
    owner_id = principal["owner_id"]
    today = SystemClock().now().date()
    key = (owner_id, today)
    limit = int(os.getenv("TRACELENS_AI_DAILY_LIMIT", "100"))
    if AI_USAGE[key] >= limit:
        raise HTTPException(status_code=429, detail="AI daily limit exceeded.", headers={"Retry-After": "86400"})
    AI_USAGE[key] += 1
    try:
        result = explain_finding(request.finding.model_dump(exclude_none=True))

        return {
            "summary": result.get(
                "summary",
                "No summary was generated.",
            ),
            "impact": result.get(
                "impact",
                "No impact explanation was generated.",
            ),
            "recommendation": result.get(
                "recommendation",
                "No recommendation was generated.",
            ),
        }

    except RuntimeError as exc:
        # Provider exceptions may echo sensitive request details.
        logger.warning(
            "AI reasoning service unavailable (exception type: %s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="AI service unavailable",
        ) from None

    except Exception as exc:
        # Avoid printing arbitrary provider exception text.
        logger.error(
            "AI reasoning request failed (exception type: %s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=500,
            detail="AI reasoning service failed.",
        ) from None
