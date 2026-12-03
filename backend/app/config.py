from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ai_provider: Literal["mock", "groq"] = "mock"

    groq_api_key: SecretStr | None = None
    groq_model: str = Field(
        default="openai/gpt-oss-20b",
        min_length=1,
        max_length=100,
    )

    ai_timeout_seconds: float = Field(
        default=20,
        gt=0,
        le=120,
    )

    ai_max_tokens: int = Field(
        default=2000,
        ge=1,
        le=8192,
    )

    @model_validator(mode="after")
    def validate_provider_configuration(self) -> "Settings":
        """Ensure the selected provider has the required configuration."""

        if self.ai_provider == "groq":
            if self.groq_api_key is None:
                raise ValueError("GROQ_API_KEY is required when AI_PROVIDER=groq.")

            if not self.groq_api_key.get_secret_value().strip():
                raise ValueError("GROQ_API_KEY cannot be empty.")

        return self


settings = Settings()
