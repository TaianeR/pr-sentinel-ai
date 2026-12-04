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
