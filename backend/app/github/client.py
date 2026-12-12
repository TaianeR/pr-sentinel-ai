import base64
import binascii
import json
import re
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from app.config import Settings, settings


class GitHubAPIError(Exception):
    """Raised when the GitHub API returns an unsuccessful response."""


class GitHubFileTooLargeError(GitHubAPIError):
    """Raised when a GitHub file exceeds the supported source size."""


class GitHubClient:
    """Read-only client for retrieving GitHub Pull Request data."""

    MAX_FILES_PER_PAGE = 100
    MAX_PAGES = 10
    MAX_FILE_CHARACTERS = 100_000
    MAX_CONTENT_RESPONSE_BYTES = 1_500_000

    def __init__(self, config: Settings | None = None) -> None:
        self.config = config if config is not None else settings

        if not self.config.github_enabled:
            raise RuntimeError("GitHub integration is disabled.")

        if self.config.github_token is None:
            raise RuntimeError("GitHub token is not configured.")

        token = self.config.github_token.get_secret_value().strip()

        if not token:
            raise RuntimeError("GitHub token cannot be empty.")

        self.base_url = self._validate_api_url(self.config.github_api_url)

        self.headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        self.timeout = httpx.Timeout(
            self.config.github_timeout_seconds,
        )

    @staticmethod
    def _validate_api_url(value: str) -> str:
        """Allow only the official GitHub API endpoint."""

        try:
            parsed = urlsplit(value)
        except ValueError as exc:
            raise RuntimeError("Invalid GitHub API URL.") from exc

        if (
            parsed.scheme != "https"
            or parsed.hostname != "api.github.com"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError("GitHub API URL must use https://api.github.com.")

        return "https://api.github.com"

    @staticmethod
    def _validate_repository_name(value: str, field: str) -> str:
        """Validate a GitHub owner or repository identifier."""

        if not isinstance(value, str):
            raise TypeError(f"GitHub {field} must be a string.")

        if field == "owner":
            valid = (
                len(value) <= 39
                and re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?",
                    value,
                )
                is not None
            )
        else:
            valid = (
                len(value) <= 100
                and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._-]*",
                    value,
                )
                is not None
                and not value.endswith(".")
                and value not in {".", ".."}
            )

        if not valid:
            raise ValueError(f"Invalid GitHub {field}.")

        return value

    def _get(
        self,
        endpoint: str,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """Perform a bounded authenticated GET request."""

        url = f"{self.base_url}/{endpoint.lstrip('/')}"

        try:
            with (
                httpx.Client(
                    headers=self.headers,
                    timeout=self.timeout,
                    follow_redirects=False,
                ) as client,
                client.stream(
                    "GET",
                    url,
                    params=params,
                ) as response,
            ):
                if response.status_code == 401:
                    raise GitHubAPIError("GitHub authentication failed.")

                if response.status_code == 403:
                    raise GitHubAPIError(
                        "GitHub denied the request. Check token permissions or rate limits."
                    )

                if response.status_code == 404:
                    raise GitHubAPIError(
                        "GitHub repository or Pull Request was not found."
                    )

                if response.status_code == 422:
                    raise GitHubAPIError("GitHub rejected the request parameters.")

                if not 200 <= response.status_code < 300:
                    raise GitHubAPIError(
                        f"GitHub API returned HTTP {response.status_code}."
                    )

                content_length = response.headers.get("Content-Length")

                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError:
                        declared_length = None

                    if (
                        declared_length is not None
                        and declared_length > self.MAX_CONTENT_RESPONSE_BYTES
                    ):
                        raise GitHubAPIError(
                            "GitHub API response exceeds the maximum supported size."
                        )

                body = bytearray()

                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > self.MAX_CONTENT_RESPONSE_BYTES:
                        raise GitHubAPIError(
                            "GitHub API response exceeds the maximum supported size."
                        )

                    body.extend(chunk)

        except httpx.TimeoutException as exc:
            raise GitHubAPIError("GitHub API request timed out.") from exc

        except httpx.RequestError as exc:
            raise GitHubAPIError("Unable to communicate with the GitHub API.") from exc

        try:
            return json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise GitHubAPIError(
                "GitHub API returned an invalid JSON response."
            ) from exc

    @staticmethod
    def _validate_pull_number(pull_number: int) -> None:
        """Validate a Pull Request number."""

        if (
            isinstance(pull_number, bool)
            or not isinstance(pull_number, int)
            or pull_number < 1
        ):
            raise ValueError("Pull Request number must be a positive integer.")

    @staticmethod
    def _validate_commit_sha(sha: str) -> str:
        """Accept only a full 40-character Git commit SHA."""

        if not isinstance(sha, str) or re.fullmatch(r"[a-fA-F0-9]{40}", sha) is None:
            raise ValueError("Invalid Git commit SHA.")

        return sha

    @staticmethod
    def _validate_file_path(path: str) -> str:
        """Reject unsafe repository paths."""

        if (
            not isinstance(path, str)
            or not path
            or len(path) > 1024
            or "\x00" in path
            or "\\" in path
            or path.startswith("/")
            or path.endswith("/")
        ):
            raise ValueError("Invalid repository file path.")

        segments = path.split("/")

        if any(segment in {"", ".", ".."} for segment in segments):
            raise ValueError("Invalid repository file path.")

        return path

    def get_pull_request(
        self,
        owner: str,
        repo: str,
        pull_number: int,
    ) -> dict[str, Any]:
        """Retrieve metadata for one Pull Request."""

        owner = self._validate_repository_name(owner, "owner")
        repo = self._validate_repository_name(repo, "repository")
        self._validate_pull_number(pull_number)

        result = self._get(f"repos/{owner}/{repo}/pulls/{pull_number}")

        if not isinstance(result, dict):
            raise GitHubAPIError("GitHub returned an invalid Pull Request.")

        return result

    def get_pull_request_files(
        self,
        owner: str,
        repo: str,
        pull_number: int,
    ) -> list[dict[str, Any]]:
        """Retrieve modified files with bounded pagination."""

        owner = self._validate_repository_name(owner, "owner")
        repo = self._validate_repository_name(repo, "repository")
        self._validate_pull_number(pull_number)

        files: list[dict[str, Any]] = []

        for page in range(1, self.MAX_PAGES + 1):
            result = self._get(
                f"repos/{owner}/{repo}/pulls/{pull_number}/files",
                params={
                    "per_page": self.MAX_FILES_PER_PAGE,
                    "page": page,
                },
            )

            if not isinstance(result, list):
                raise GitHubAPIError(
                    "GitHub returned an invalid Pull Request files response."
                )

            if not result:
                return files

            files.extend(result)

            if len(result) < self.MAX_FILES_PER_PAGE:
                return files

        raise GitHubAPIError(
            "Pull Request exceeds the maximum supported pagination limit."
        )

    def get_file_content(
        self,
        owner: str,
        repo: str,
        path: str,
        commit_sha: str,
    ) -> str:
        """Retrieve and safely decode a file at a specific commit."""

        owner = self._validate_repository_name(owner, "owner")
        repo = self._validate_repository_name(repo, "repository")
        path = self._validate_file_path(path)
        commit_sha = self._validate_commit_sha(commit_sha)

        encoded_path = quote(path, safe="/")

        result = self._get(
            f"repos/{owner}/{repo}/contents/{encoded_path}",
            params={"ref": commit_sha},
        )

        if not isinstance(result, dict):
            raise GitHubAPIError("GitHub returned an invalid file response.")

        if result.get("type") != "file":
            raise GitHubAPIError("GitHub response is not a regular file.")

        if result.get("encoding") != "base64":
            raise GitHubAPIError("GitHub file has an unsupported encoding.")

        content = result.get("content")

        if not isinstance(content, str):
            raise GitHubAPIError("GitHub returned invalid file content.")

        declared_size = result.get("size")

        if (
            isinstance(declared_size, bool)
            or not isinstance(declared_size, int)
            or declared_size < 0
        ):
            raise GitHubAPIError("GitHub returned invalid file size metadata.")

        if declared_size > self.MAX_FILE_CHARACTERS:
            raise GitHubFileTooLargeError(
                "GitHub file exceeds the maximum supported size."
            )

        if len(content) > self.MAX_CONTENT_RESPONSE_BYTES:
            raise GitHubAPIError(
                "GitHub file response exceeds the maximum supported size."
            )

        # GitHub may wrap Base64 content with whitespace and line breaks.
        # Remove only ASCII whitespace before strict Base64 validation.
        normalized_content = content.translate(str.maketrans("", "", " \t\r\n"))

        try:
            decoded = base64.b64decode(normalized_content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise GitHubAPIError(
                "GitHub returned invalid Base64 file content."
            ) from exc

        if len(decoded) != declared_size:
            raise GitHubAPIError("GitHub file size does not match its declared size.")

        try:
            source_code = decoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise GitHubAPIError("GitHub file is not valid UTF-8 text.") from exc

        if not source_code:
            raise GitHubAPIError("GitHub returned empty file content.")

        if len(source_code) > self.MAX_FILE_CHARACTERS:
            raise GitHubFileTooLargeError(
                "GitHub file exceeds the maximum supported size."
            )

        return source_code
