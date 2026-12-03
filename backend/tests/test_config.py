import pytest
from app.config import Settings
from pydantic import ValidationError


def test_settings_use_mock_provider_by_default():
    config = Settings(_env_file=None)

    assert config.ai_provider == "mock"
    assert config.groq_model == "openai/gpt-oss-20b"
    assert config.ai_timeout_seconds == 20
    assert config.ai_max_tokens == 2000


def test_settings_accept_valid_groq_configuration():
    config = Settings(
        _env_file=None,
        ai_provider="groq",
        groq_api_key="test-api-key",
    )

    assert config.ai_provider == "groq"
    assert config.groq_api_key.get_secret_value() == "test-api-key"


def test_settings_reject_groq_without_api_key():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ai_provider="groq",
        )


def test_settings_reject_empty_groq_api_key():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ai_provider="groq",
            groq_api_key="   ",
        )


def test_settings_reject_unknown_provider():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ai_provider="unknown",
        )


def test_settings_reject_invalid_timeout():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ai_timeout_seconds=0,
        )


def test_settings_reject_invalid_max_tokens():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ai_max_tokens=0,
        )


def test_groq_api_key_is_masked():
    config = Settings(
        _env_file=None,
        ai_provider="groq",
        groq_api_key="test-api-key",
    )

    assert "test-api-key" not in repr(config.groq_api_key)
    assert "test-api-key" not in str(config.groq_api_key)
