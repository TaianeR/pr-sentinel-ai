from typing import Self

from pydantic import BaseModel, Field, model_validator


class AnalysisRequest(BaseModel):
    source_code: str = Field(
        min_length=1,
        max_length=100000,
        description="Python source code to analyze",
    )

    filename: str = Field(default="unknown.py", min_length=1, max_length=255)


class BatchFileRequest(BaseModel):
    source_code: str = Field(
        min_length=1,
        max_length=100000,
        description="Python source code to analyze",
    )

    filename: str = Field(min_length=1, max_length=255)


class BatchAnalysisRequest(BaseModel):
    files: list[BatchFileRequest] = Field(
        min_length=1,
        max_length=10,
        description="Python files to analyze in one batch",
    )

    @model_validator(mode="after")
    def validate_total_source_size(self) -> Self:
        total_characters = sum(len(file.source_code) for file in self.files)

        if total_characters > 500000:
            raise ValueError(
                "The combined source code must not exceed 500000 characters."
            )

        return self
