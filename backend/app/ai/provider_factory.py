from app.ai.groq_provider import GroqProvider
from app.ai.mock_provider import MockProvider
from app.ai.provider import AIProvider
from app.config import Settings, settings


def create_ai_provider(config: Settings | None = None) -> AIProvider:
    """Create the configured AI provider."""

    selected_config = config if config is not None else settings

    if selected_config.ai_provider == "groq":
        return GroqProvider(config=selected_config)

    return MockProvider()
