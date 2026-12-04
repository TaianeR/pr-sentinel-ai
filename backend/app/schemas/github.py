import re

from pydantic import BaseModel, Field, field_validator


class GitHubPullRequestAnalysisRequest(BaseModel):
    """Request schema for GitHub Pull Request analysis."""

    owner: str = Field(
        min_length=1,
        max_length=39,
        description="GitHub repository owner",
    )

    repo: str = Field(
        min_length=1,
        max_length=100,
        description="GitHub repository name",
    )

    pull_number: int = Field(
        gt=0,
        strict=True,
        description="Positive GitHub Pull Request number",
    )

    @field_validator("owner")
    @classmethod
    def validate_owner(cls, value: str) -> str:
        if (
            re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?",
                value,
            )
            is None
        ):
            raise ValueError("Invalid GitHub owner.")

        return value

    @field_validator("repo")
    @classmethod
    def validate_repo(cls, value: str) -> str:
        if (
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value) is None
            or value.endswith(".")
            or value in {".", ".."}
        ):
            raise ValueError("Invalid GitHub repository name.")

        return value
