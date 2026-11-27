from pydantic import BaseModel, Field


class AnalysisRequest(BaseModel):
    source_code: str = Field(
        min_length=1, max_length=100000, description="Python source code to analyze"
    )

    filename: str = Field(default="unknown.py", min_length=1, max_length=255)
