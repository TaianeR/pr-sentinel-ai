import base64

import httpx
import pytest
from app.config import Settings
from app.github.client import (
    GitHubAPIError,
    GitHubClient,
    GitHubFileTooLargeError,
)


@pytest.fixture
def github_config():
    return Settings(
        _env_file=None,
        github_enabled=True,
        github_token="github-test-token",
    )


def install_mock_transport(monkeypatch, handler):
    original_client = httpx.Client
    transport = httpx.MockTransport(handler)

    def create_client(**kwargs):
        return original_client(
            transport=transport,
            **kwargs,
        )

    monkeypatch.setattr(
        "app.github.client.httpx.Client",
        create_client,
    )


def test_github_client_rejects_disabled_integration():
    config = Settings(_env_file=None)

    with pytest.raises(RuntimeError, match="disabled"):
        GitHubClient(config)


def test_github_client_accepts_official_api_url():
    config = Settings(
        _env_file=None,
        github_enabled=True,
        github_token="github-test-token",
        github_api_url="https://api.github.com/",
    )

    client = GitHubClient(config)

    assert client.base_url == "https://api.github.com"


@pytest.mark.parametrize(
    "api_url",
    [
        "http://api.github.com",
        "https://malicious.example",
        "https://api.github.com.malicious.example",
        "https://user:password@api.github.com",
        "https://api.github.com:8443",
        "https://api.github.com/other-path",
        "https://api.github.com?redirect=example.com",
        "https://api.github.com#fragment",
    ],
)
def test_github_client_rejects_unsafe_api_urls(api_url):
    config = Settings(
        _env_file=None,
        github_enabled=True,
        github_token="github-test-token",
        github_api_url=api_url,
    )

    with pytest.raises(RuntimeError, match="GitHub API URL"):
        GitHubClient(config)


def test_get_pull_request_success(github_config, monkeypatch):
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/repos/owner/repo/pulls/12"
        assert request.headers["Authorization"] == "Bearer github-test-token"
        assert request.headers["X-GitHub-Api-Version"] == "2022-11-28"

        return httpx.Response(
            200,
            json={
                "number": 12,
                "title": "Security improvement",
                "state": "open",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)
    result = client.get_pull_request("owner", "repo", 12)

    assert result["number"] == 12
    assert result["title"] == "Security improvement"


def test_github_api_does_not_follow_redirects(
    github_config,
    monkeypatch,
):
    requested_urls = []

    def handler(request):
        requested_urls.append(str(request.url))

        return httpx.Response(
            302,
            headers={
                "Location": "https://malicious.example/steal-token",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="HTTP 302"):
        client.get_pull_request("owner", "repo", 12)

    assert len(requested_urls) == 1
    assert requested_urls[0].startswith("https://api.github.com/")
    assert "malicious.example" not in requested_urls[0]


@pytest.mark.parametrize(
    "status_code",
    [301, 302, 303, 307, 308],
)
def test_github_api_rejects_all_redirect_status_codes(
    github_config,
    monkeypatch,
    status_code,
):
    requested_urls = []

    def handler(request):
        requested_urls.append(str(request.url))

        return httpx.Response(
            status_code,
            headers={
                "Location": "https://malicious.example/redirect",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(
        GitHubAPIError,
        match=f"HTTP {status_code}",
    ):
        client.get_pull_request("owner", "repo", 12)

    assert len(requested_urls) == 1


def test_get_pull_request_files_with_pagination(
    github_config,
    monkeypatch,
):
    requested_pages = []

    def handler(request):
        page = int(request.url.params["page"])
        requested_pages.append(page)

        if page == 1:
            return httpx.Response(
                200,
                json=[
                    {
                        "filename": "backend/app/main.py",
                        "status": "modified",
                    }
                ],
            )

        return httpx.Response(200, json=[])

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)
    result = client.get_pull_request_files("owner", "repo", 12)

    assert len(result) == 1
    assert result[0]["filename"] == "backend/app/main.py"
    assert requested_pages == [1]


def test_get_pull_request_files_fetches_next_page_when_page_is_full(
    github_config,
    monkeypatch,
):
    requested_pages = []

    def handler(request):
        page = int(request.url.params["page"])
        requested_pages.append(page)

        if page == 1:
            return httpx.Response(
                200,
                json=[{"filename": f"src/file_{index}.py"} for index in range(100)],
            )

        if page == 2:
            return httpx.Response(
                200,
                json=[
                    {"filename": "src/extra_a.py"},
                    {"filename": "src/extra_b.py"},
                ],
            )

        return httpx.Response(200, json=[])

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)
    result = client.get_pull_request_files("owner", "repo", 12)

    assert len(result) == 102
    assert requested_pages == [1, 2]
    assert result[-2]["filename"] == "src/extra_a.py"
    assert result[-1]["filename"] == "src/extra_b.py"


@pytest.mark.parametrize(
    ("owner", "repo", "pull_number"),
    [
        ("", "repo", 1),
        ("owner", "", 1),
        ("../owner", "repo", 1),
        ("owner", "../repo", 1),
        ("owner", "repo", 0),
        ("owner", "repo", -1),
        ("owner", "repo", True),
    ],
)
def test_rejects_invalid_repository_arguments(
    github_config,
    owner,
    repo,
    pull_number,
):
    client = GitHubClient(github_config)

    with pytest.raises(ValueError):
        client.get_pull_request(owner, repo, pull_number)


@pytest.mark.parametrize(
    ("status_code", "message"),
    [
        (401, "authentication failed"),
        (403, "denied"),
        (404, "not found"),
        (422, "rejected"),
        (500, "HTTP 500"),
    ],
)
def test_github_api_http_errors(
    github_config,
    monkeypatch,
    status_code,
    message,
):
    def handler(request):
        return httpx.Response(
            status_code,
            json={"message": "simulated error"},
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match=message):
        client.get_pull_request("owner", "repo", 12)


def test_github_api_timeout(github_config, monkeypatch):
    def handler(request):
        raise httpx.ReadTimeout("simulated timeout")

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="timed out"):
        client.get_pull_request("owner", "repo", 12)


def test_github_api_invalid_json(github_config, monkeypatch):
    def handler(request):
        return httpx.Response(
            200,
            content=b"invalid-json",
            headers={"Content-Type": "application/json"},
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="invalid JSON"):
        client.get_pull_request("owner", "repo", 12)


def test_github_api_rejects_invalid_pull_request_response(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(200, json=["unexpected", "list"])

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="invalid Pull Request"):
        client.get_pull_request("owner", "repo", 12)


def test_github_api_rejects_invalid_files_response(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(200, json={"files": []})

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="invalid Pull Request files"):
        client.get_pull_request_files("owner", "repo", 12)


def test_github_api_enforces_pagination_limit(
    github_config,
    monkeypatch,
):
    requested_pages = []

    def handler(request):
        page = int(request.url.params["page"])
        requested_pages.append(page)

        return httpx.Response(
            200,
            json=[{"filename": f"file_{page}_{index}.py"} for index in range(100)],
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="pagination limit"):
        client.get_pull_request_files("owner", "repo", 12)

    assert len(requested_pages) == 10
    assert requested_pages[-1] == 10


def test_get_file_content_success(github_config, monkeypatch):
    source_code = "import os\nos.system('echo test')\n"
    encoded_content = base64.b64encode(source_code.encode("utf-8")).decode("ascii")

    requested = {}

    def handler(request):
        requested["path"] = request.url.path
        requested["ref"] = request.url.params["ref"]

        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "base64",
                "size": len(source_code.encode("utf-8")),
                "content": encoded_content,
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)
    result = client.get_file_content(
        "owner",
        "repo",
        "backend/main.py",
        "a" * 40,
    )

    assert result == source_code
    assert requested["path"] == "/repos/owner/repo/contents/backend/main.py"
    assert requested["ref"] == "a" * 40


def test_get_file_content_accepts_base64_with_line_breaks(
    github_config,
    monkeypatch,
):
    source_code = "import os\nos.system('echo test')\n"
    encoded_content = base64.b64encode(source_code.encode("utf-8")).decode("ascii")

    wrapped_content = "\n".join(
        encoded_content[index : index + 16]
        for index in range(0, len(encoded_content), 16)
    )

    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "base64",
                "size": len(source_code.encode("utf-8")),
                "content": wrapped_content,
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    result = client.get_file_content(
        "owner",
        "repo",
        "main.py",
        "a" * 40,
    )

    assert result == source_code


@pytest.mark.parametrize(
    "sha",
    [
        "",
        "abc",
        "g" * 40,
        "a" * 39,
        "a" * 41,
        None,
    ],
)
def test_get_file_content_rejects_invalid_sha(
    github_config,
    sha,
):
    client = GitHubClient(github_config)

    with pytest.raises(ValueError, match="SHA"):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            sha,
        )


@pytest.mark.parametrize(
    "path",
    [
        "",
        "../secret.py",
        "backend/../secret.py",
        "/etc/passwd",
        "backend\\secret.py",
        "backend//main.py",
        "backend/./main.py",
        "backend/main.py/",
        "backend/\x00main.py",
    ],
)
def test_get_file_content_rejects_unsafe_paths(
    github_config,
    path,
):
    client = GitHubClient(github_config)

    with pytest.raises(ValueError, match="path"):
        client.get_file_content(
            "owner",
            "repo",
            path,
            "a" * 40,
        )


def test_get_file_content_rejects_non_file_response(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "symlink",
                "encoding": "base64",
                "size": 4,
                "content": "dGVzdA==",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="regular file"):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            "a" * 40,
        )


def test_get_file_content_rejects_unsupported_encoding(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "none",
                "size": 4,
                "content": "test",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="encoding"):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            "a" * 40,
        )


def test_get_file_content_rejects_invalid_base64(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "base64",
                "size": 4,
                "content": "not-valid-base64!",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="Base64"):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            "a" * 40,
        )


def test_get_file_content_rejects_invalid_utf8(
    github_config,
    monkeypatch,
):
    invalid_utf8 = base64.b64encode(b"\xff\xfe").decode("ascii")

    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "base64",
                "size": 2,
                "content": invalid_utf8,
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="UTF-8"):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            "a" * 40,
        )


def test_get_file_content_rejects_size_mismatch(
    github_config,
    monkeypatch,
):
    encoded_content = base64.b64encode(b"test").decode("ascii")

    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "base64",
                "size": 100,
                "content": encoded_content,
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(GitHubAPIError, match="size"):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            "a" * 40,
        )


def test_get_file_content_rejects_oversized_file(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "type": "file",
                "encoding": "base64",
                "size": 100_001,
                "content": "",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(
        GitHubFileTooLargeError,
        match="maximum supported size",
    ):
        client.get_file_content(
            "owner",
            "repo",
            "main.py",
            "a" * 40,
        )


def test_github_api_rejects_oversized_content_length(
    github_config,
    monkeypatch,
):
    def handler(request):
        return httpx.Response(
            200,
            content=b"",
            headers={
                "Content-Length": str(GitHubClient.MAX_CONTENT_RESPONSE_BYTES + 1),
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(
        GitHubAPIError,
        match="maximum supported size",
    ):
        client.get_pull_request("owner", "repo", 12)


def test_github_api_rejects_oversized_stream_even_with_false_content_length(
    github_config,
    monkeypatch,
):
    oversized_content = b"x" * (GitHubClient.MAX_CONTENT_RESPONSE_BYTES + 1)

    def handler(request):
        return httpx.Response(
            200,
            stream=httpx.ByteStream(oversized_content),
            headers={
                "Content-Type": "application/json",
                "Content-Length": "0",
            },
        )

    install_mock_transport(monkeypatch, handler)

    client = GitHubClient(github_config)

    with pytest.raises(
        GitHubAPIError,
        match="maximum supported size",
    ):
        client.get_pull_request("owner", "repo", 12)
