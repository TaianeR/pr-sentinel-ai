from unittest.mock import MagicMock

import pytest
from app.config import settings
from app.github.client import GitHubAPIError
from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)


@pytest.fixture
def github_settings_enabled(monkeypatch):
    monkeypatch.setattr(settings, "github_enabled", True)
    monkeypatch.setattr(
        settings,
        "github_token",
        "github-test-token",
    )


def test_github_pull_request_endpoint_returns_503_when_disabled(
    monkeypatch,
):
    monkeypatch.setattr(settings, "github_enabled", False)

    response = client.post(
        "/api/v1/github/pull-request",
        json={
            "owner": "owner",
            "repo": "repo",
            "pull_number": 12,
        },
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "GitHub integration is disabled."


def test_github_pull_request_endpoint_validates_request():
    response = client.post(
        "/api/v1/github/pull-request",
        json={
            "owner": "../invalid",
            "repo": "repo",
            "pull_number": 12,
        },
    )

    assert response.status_code == 422


def test_github_pull_request_endpoint_rejects_invalid_pull_number():
    response = client.post(
        "/api/v1/github/pull-request",
        json={
            "owner": "owner",
            "repo": "repo",
            "pull_number": 0,
        },
    )

    assert response.status_code == 422


def test_github_pull_request_endpoint_rejects_boolean_pull_number():
    response = client.post(
        "/api/v1/github/pull-request",
        json={
            "owner": "owner",
            "repo": "repo",
            "pull_number": True,
        },
    )

    assert response.status_code == 422


def test_github_pull_request_endpoint_returns_analysis(
    github_settings_enabled,
    monkeypatch,
):
    expected_result = {
        "pull_request": {
            "owner": "owner",
            "repository": "repo",
            "number": 12,
            "title": "Security improvement",
            "url": "https://github.com/owner/repo/pull/12",
            "head_sha": "a" * 40,
            "source_repository": "owner/repo",
        },
        "files": {
            "analyzed": 1,
            "skipped_non_python": 0,
            "skipped_removed": 0,
        },
        "analysis": {
            "files_analyzed": 1,
            "findings": [],
            "risk": {"level": "low"},
        },
    }

    service = MagicMock()
    service.analyze.return_value = expected_result

    monkeypatch.setattr(
        "app.api.routes.github.GitHubClient",
        MagicMock(return_value=MagicMock()),
    )
    monkeypatch.setattr(
        "app.api.routes.github.GitHubPullRequestService",
        MagicMock(return_value=service),
    )

    response = client.post(
        "/api/v1/github/pull-request",
        json={
            "owner": "owner",
            "repo": "repo",
            "pull_number": 12,
        },
    )

    assert response.status_code == 200
    assert response.json() == expected_result

    service.analyze.assert_called_once_with(
        owner="owner",
        repo="repo",
        pull_number=12,
    )


def test_github_pull_request_endpoint_handles_github_api_errors(
    github_settings_enabled,
    monkeypatch,
):
    service = MagicMock()
    service.analyze.side_effect = GitHubAPIError("Pull Request not found.")

    monkeypatch.setattr(
        "app.api.routes.github.GitHubClient",
        MagicMock(return_value=MagicMock()),
    )
    monkeypatch.setattr(
        "app.api.routes.github.GitHubPullRequestService",
        MagicMock(return_value=service),
    )

    response = client.post(
        "/api/v1/github/pull-request",
        json={
            "owner": "owner",
            "repo": "repo",
            "pull_number": 12,
        },
    )

    assert response.status_code == 502
    assert response.json()["detail"] == "Pull Request not found."


def test_github_pull_request_sarif_endpoint_preserves_partial_analysis(
    github_settings_enabled,
    monkeypatch,
):
    expected_result = {
        "analysis_status": "partial",
        "pull_request": {
            "owner": "owner",
            "repository": "repo",
            "number": 12,
            "title": "Security improvement",
            "url": "https://github.com/owner/repo/pull/12",
            "head_sha": "a" * 40,
            "source_repository": "owner/repo",
        },
        "files": {
            "analyzed": 1,
            "analyzed_files": ["example.py"],
            "skipped_non_python": 0,
            "skipped_removed": 0,
            "skipped_oversized": 1,
            "skipped_files": [
                {
                    "filename": "large.py",
                    "reason": "file_too_large",
                }
            ],
        },
        "analysis": {
            "files_analyzed": 1,
            "findings": [
                {
                    "rule_id": "PY002",
                    "title": "Dynamic code execution",
                    "severity": "high",
                    "confidence": 0.95,
                    "file": "example.py",
                    "line": 3,
                    "evidence": "Use of eval() detected.",
                    "recommendation": "Avoid eval() with untrusted input.",
                }
            ],
            "risk": {"level": "high"},
        },
    }

    service = MagicMock()
    service.analyze.return_value = expected_result

    monkeypatch.setattr(
        "app.api.routes.github.GitHubClient",
        MagicMock(return_value=MagicMock()),
    )
    monkeypatch.setattr(
        "app.api.routes.github.GitHubPullRequestService",
        MagicMock(return_value=service),
    )

    response = client.post(
        "/api/v1/github/pull-request/sarif",
        json={
            "owner": "owner",
            "repo": "repo",
            "pull_number": 12,
        },
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/sarif+json")

    report = response.json()
    run = report["runs"][0]

    assert report["version"] == "2.1.0"
    assert run["properties"]["analysis_status"] == "partial"
    assert run["properties"]["pull_request"]["number"] == 12
    assert run["properties"]["files"]["skipped_oversized"] == 1
    assert run["properties"]["files"]["skipped_files"][0]["reason"] == "file_too_large"

    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "PY002"
    assert run["results"][0]["level"] == "error"

    assert run["artifacts"] == [
        {
            "location": {"uri": "example.py"},
            "properties": {"analysis_status": "analyzed"},
        },
        {
            "location": {"uri": "large.py"},
            "properties": {
                "analysis_status": "skipped",
                "skip_reason": "file_too_large",
            },
        },
    ]

    service.analyze.assert_called_once_with(
        owner="owner",
        repo="repo",
        pull_number=12,
    )
