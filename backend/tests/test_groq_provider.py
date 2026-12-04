import json

import httpx
import pytest
from app.ai.groq_provider import GroqProvider
from app.config import Settings
from pydantic import SecretStr


def create_settings(api_key: str | None = "test-api-key") -> Settings:
    return Settings(
        ai_provider="groq",
        groq_api_key=SecretStr(api_key) if api_key else None,
        groq_model="openai/gpt-oss-20b",
        ai_timeout_seconds=5,
        ai_max_tokens=2000,
    )


def create_provider(handler, api_key: str | None = "test-api-key"):
    client = httpx.Client(
        transport=httpx.MockTransport(handler),
    )
    provider = GroqProvider(
        config=create_settings(api_key),
        client=client,
    )
    return provider, client


def create_findings():
    return [
        {
            "rule_id": "PY002",
            "title": "Dynamic code execution",
            "severity": "high",
            "line": 10,
            "recommendation": "Avoid eval().",
        }
    ]


def create_risk():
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


def create_valid_review():
    return {
        "summary": "One finding was detected.",
        "explanations": [
            {
                "rule_id": "PY002",
                "title": "Dynamic code execution",
                "severity": "high",
                "line": 10,
                "explanation": "Dynamic execution can be unsafe.",
                "recommendation": "Avoid eval().",
            }
        ],
        "recommendations": [
            "Review the finding before merging.",
        ],
    }


def test_groq_provider_rejects_missing_api_key():
    with pytest.raises(ValueError, match="GROQ_API_KEY"):
        create_settings(api_key=None)


def test_groq_provider_sends_expected_request():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["authorization"] = request.headers["Authorization"]
        captured["payload"] = json.loads(request.content)

        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(create_valid_review())}}]
            },
        )

    provider, client = create_provider(handler)

    try:
        provider.review(
            findings=create_findings(),
            risk=create_risk(),
        )
    finally:
        client.close()

    assert captured["authorization"] == "Bearer test-api-key"
    assert captured["payload"]["model"] == "openai/gpt-oss-20b"
    assert captured["payload"]["temperature"] == 0
    assert captured["payload"]["response_format"]["json_schema"]["strict"] is True


def test_groq_provider_returns_structured_review():
    provider, client = create_provider(
        lambda request: httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(create_valid_review())}}]
            },
        )
    )

    try:
        result = provider.review(
            findings=create_findings(),
            risk=create_risk(),
        )
    finally:
        client.close()

    assert result.summary == "One finding was detected."
    assert len(result.explanations) == 1
    assert result.explanations[0].rule_id == "PY002"


def test_groq_provider_propagates_http_errors():
    provider, client = create_provider(
        lambda request: httpx.Response(401, json={"error": "Unauthorized"})
    )

    try:
        with pytest.raises(httpx.HTTPStatusError):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_malformed_response():
    provider, client = create_provider(lambda request: httpx.Response(200, json={}))

    try:
        with pytest.raises(ValueError, match="invalid structured"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_invalid_json_content():
    provider, client = create_provider(
        lambda request: httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not-json"}}]},
        )
    )

    try:
        with pytest.raises(ValueError, match="invalid structured"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_empty_content():
    provider, client = create_provider(
        lambda request: httpx.Response(
            200,
            json={"choices": [{"message": {"content": "  "}}]},
        )
    )

    try:
        with pytest.raises(ValueError, match="empty response content"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_invalid_review_schema():
    invalid_review = create_valid_review()
    invalid_review["unexpected"] = "field"

    provider, client = create_provider(
        lambda request: httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(invalid_review)}}]},
        )
    )

    try:
        with pytest.raises(ValueError, match="invalid structured"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_rejects_invalid_http_json():
    provider, client = create_provider(
        lambda request: httpx.Response(
            200,
            content=b"invalid-json",
            headers={"Content-Type": "application/json"},
        )
    )

    try:
        with pytest.raises(ValueError, match="invalid structured"):
            provider.review(
                findings=create_findings(),
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_uses_batch_schema_when_file_id_is_present():
    batch_review = create_valid_review()
    batch_review["explanations"][0]["file_id"] = "file_0"

    findings = [
        {
            **create_findings()[0],
            "file_id": "file_0",
        }
    ]

    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)

        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(batch_review)}}]},
        )

    provider, client = create_provider(handler)

    try:
        result = provider.review(
            findings=findings,
            risk=create_risk(),
            is_batch=True,
        )
    finally:
        client.close()

    schema = captured["payload"]["response_format"]["json_schema"]["schema"]
    explanation_schema = schema["properties"]["explanations"]["items"]

    assert "file_id" in explanation_schema["properties"]
    assert "file_id" in explanation_schema["required"]
    assert result.explanations[0].file_id == "file_0"


def test_groq_provider_rejects_batch_findings_without_file_id():
    findings = [
        {
            **create_findings()[0],
            "file_id": "file_0",
        },
        {
            **create_findings()[0],
            "line": 20,
        },
    ]

    provider, client = create_provider(lambda request: httpx.Response(200, json={}))

    try:
        with pytest.raises(ValueError, match="file_id"):
            provider.review(
                findings=findings,
                risk=create_risk(),
                is_batch=True,
            )
    finally:
        client.close()


def test_groq_provider_rejects_file_id_in_single_file_mode():
    findings = [
        {
            **create_findings()[0],
            "file_id": "file_0",
        }
    ]

    provider, client = create_provider(lambda request: httpx.Response(200, json={}))

    try:
        with pytest.raises(ValueError, match="must not contain"):
            provider.review(
                findings=findings,
                risk=create_risk(),
            )
    finally:
        client.close()


def test_groq_provider_uses_batch_schema_with_empty_findings():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)

        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": "No findings detected.",
                                    "explanations": [],
                                    "recommendations": [
                                        "Continue following secure coding practices."
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    provider, client = create_provider(handler)

    try:
        result = provider.review(
            findings=[],
            risk={
                "score": 0,
                "level": "low",
                "total_findings": 0,
                "breakdown": {
                    "info": 0,
                    "low": 0,
                    "medium": 0,
                    "high": 0,
                    "critical": 0,
                },
            },
            is_batch=True,
        )
    finally:
        client.close()

    schema = captured["payload"]["response_format"]["json_schema"]["schema"]

    assert "file_id" in schema["properties"]["explanations"]["items"]["properties"]
    assert result.explanations == []
