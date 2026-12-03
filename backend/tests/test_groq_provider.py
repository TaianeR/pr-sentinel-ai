import json

import httpx
import pytest
from app.ai.groq_provider import GroqProvider
from app.config import Settings
from app.schemas.ai_review import AIReviewResponse
from pydantic import SecretStr


def create_config() -> Settings:
    return Settings(
        _env_file=None,
        ai_provider="groq",
        groq_api_key=SecretStr("test-api-key"),
        groq_model="openai/gpt-oss-20b",
        ai_timeout_seconds=15,
        ai_max_tokens=2000,
    )


def create_valid_review() -> dict:
    return {
        "summary": "A potential dynamic execution risk was detected.",
        "explanations": [
            {
                "rule_id": "PY002",
                "title": "Dynamic code execution",
                "severity": "high",
                "line": 10,
                "explanation": "The eval function executes dynamically supplied code.",
                "recommendation": "Avoid eval and use safer alternatives.",
            }
        ],
        "recommendations": ["Review the use of dynamic code execution."],
    }


def create_findings() -> list[dict]:
    return [
        {
            "rule_id": "PY002",
            "title": "Dynamic code execution",
            "severity": "high",
            "line": 10,
            "confidence": 1.0,
            "recommendation": "Avoid eval.",
        }
    ]


def create_risk() -> dict:
    return {
        "score": 24,
        "level": "high",
        "total_findings": 1,
        "breakdown": {
            "info": 0,
            "low": 0,
            "medium": 0,
            "high": 1,
            "critical": 0,
        },
    }


def create_provider(handler) -> tuple[GroqProvider, httpx.Client]:
    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport)

    provider = GroqProvider(
        config=create_config(),
        client=client,
    )

    return provider, client


def test_groq_provider_rejects_missing_api_key():
    config = Settings(_env_file=None)

    with pytest.raises(ValueError, match="API key"):
        GroqProvider(config=config)


def test_groq_provider_sends_expected_request():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["authorization"] = request.headers["Authorization"]
        captured["payload"] = json.loads(request.content)
        captured["timeout"] = request.extensions["timeout"]

        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(create_valid_review())}}]
            },
        )

    provider, client = create_provider(handler)

    try:
        result = provider.review(
            findings=create_findings(),
            risk=create_risk(),
        )
    finally:
        client.close()

    assert isinstance(result, AIReviewResponse)
    assert captured["url"] == GroqProvider.API_URL
    assert captured["authorization"] == "Bearer test-api-key"
    assert captured["payload"]["model"] == "openai/gpt-oss-20b"
    assert captured["payload"]["temperature"] == 0
    assert captured["payload"]["max_completion_tokens"] == 2000
    assert captured["payload"]["response_format"]["type"] == "json_schema"
    assert captured["payload"]["messages"][1]["content"]
    assert captured["timeout"]["read"] == 15


def test_groq_provider_returns_structured_review():
    review_data = create_valid_review()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(review_data)}}]},
        )

    provider, client = create_provider(handler)

    try:
        result = provider.review(
            findings=create_findings(),
            risk=create_risk(),
        )
    finally:
        client.close()

    assert result.summary == review_data["summary"]
    assert len(result.explanations) == 1
    assert result.explanations[0].rule_id == "PY002"


def test_groq_provider_propagates_http_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "Internal server error"})

    provider, client = create_provider(handler)

    try:
        with pytest.raises(httpx.HTTPStatusError):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_malformed_response():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"unexpected": "response"},
        )

    provider, client = create_provider(handler)

    try:
        with pytest.raises(ValueError, match="invalid structured"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_invalid_json_content():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "{invalid json"}}]},
        )

    provider, client = create_provider(handler)

    try:
        with pytest.raises(ValueError):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_empty_content():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": ""}}]},
        )

    provider, client = create_provider(handler)

    try:
        with pytest.raises(ValueError, match="empty response"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_invalid_review_schema():
    invalid_review = create_valid_review()
    invalid_review["explanations"][0]["severity"] = "extreme"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(invalid_review)}}]},
        )

    provider, client = create_provider(handler)

    try:
        with pytest.raises(ValueError, match="invalid structured"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_invalid_http_json():
    def handler(request):
        return httpx.Response(
            200,
            content=b"{invalid json",
            headers={"Content-Type": "application/json"},
        )

    provider, client = create_provider(handler)

    try:
        with pytest.raises(
            ValueError,
            match="invalid structured review response",
        ):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()
