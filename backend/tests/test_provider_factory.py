from app.ai.groq_provider import GroqProvider
from app.ai.mock_provider import MockProvider
from app.ai.provider_factory import create_ai_provider
from app.config import Settings


def test_factory_creates_mock_provider_by_default():
    config = Settings(_env_file=None)

    provider = create_ai_provider(config)

    assert isinstance(provider, MockProvider)
    assert provider.name == "mock"


def test_factory_creates_groq_provider_when_configured():
    config = Settings(
        _env_file=None,
        ai_provider="groq",
        groq_api_key="test-api-key",
    )

    provider = create_ai_provider(config)

    assert isinstance(provider, GroqProvider)
    assert provider.name == "groq"
