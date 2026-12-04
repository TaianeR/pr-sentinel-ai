from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AIExplanation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    rule_id: str = Field(min_length=5, max_length=10)
    title: str = Field(min_length=1, max_length=200)
    severity: Literal["info", "low", "medium", "high", "critical"]
    line: int = Field(ge=1)
    explanation: str = Field(min_length=1, max_length=2000)
    recommendation: str = Field(min_length=1, max_length=1000)
    file_id: str | None = Field(default=None, min_length=1, max_length=32)


class AIReviewResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    summary: str = Field(min_length=1, max_length=2000)
    explanations: list[AIExplanation] = Field(max_length=100)
    recommendations: list[str] = Field(max_length=20)


class AIReviewResult(AIReviewResponse):
    provider: str = Field(min_length=1, max_length=50)
