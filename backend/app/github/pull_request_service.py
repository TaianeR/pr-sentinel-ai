from typing import Any

from app.github.client import (
    GitHubAPIError,
    GitHubClient,
    GitHubFileTooLargeError,
)
from app.services.analysis_service import AnalysisService


class GitHubPullRequestService:
    """Fetch and analyze Python files from a GitHub Pull Request."""

    MAX_PYTHON_FILES = 10
    MAX_TOTAL_CHARACTERS = 500_000

    def __init__(
        self,
        github_client: GitHubClient,
        analysis_service: AnalysisService,
    ) -> None:
        self.github_client = github_client
        self.analysis_service = analysis_service

    @staticmethod
    def _validate_metadata(
        pull_request: dict[str, Any],
    ) -> tuple[str, str, str, str]:
        """Validate PR metadata and return its head repository and SHA."""

        head = pull_request.get("head")

        if not isinstance(head, dict):
            raise GitHubAPIError("GitHub returned invalid Pull Request head data.")

        sha = head.get("sha")

        try:
            GitHubClient._validate_commit_sha(sha)
        except (TypeError, ValueError) as exc:
            raise GitHubAPIError(
                "GitHub returned an invalid Pull Request commit SHA."
            ) from exc

        head_repo = head.get("repo")

        if not isinstance(head_repo, dict):
            raise GitHubAPIError("Pull Request source repository is unavailable.")

        full_name = head_repo.get("full_name")

        if not isinstance(full_name, str) or full_name.count("/") != 1:
            raise GitHubAPIError("GitHub returned an invalid source repository.")

        owner, repo = full_name.split("/")

        try:
            GitHubClient._validate_repository_name(owner, "owner")
            GitHubClient._validate_repository_name(repo, "repository")
        except (TypeError, ValueError) as exc:
            raise GitHubAPIError(
                "GitHub returned an invalid source repository."
            ) from exc

        title = pull_request.get("title")

        if not isinstance(title, str):
            raise GitHubAPIError("GitHub returned an invalid Pull Request title.")

        html_url = pull_request.get("html_url")

        if not isinstance(html_url, str) or not html_url.startswith(
            "https://github.com/"
        ):
            raise GitHubAPIError("GitHub returned an invalid Pull Request URL.")

        return owner, repo, sha, title

    def analyze(
        self,
        owner: str,
        repo: str,
        pull_number: int,
    ) -> dict[str, Any]:
        """Analyze the Python files belonging to one Pull Request."""

        owner = GitHubClient._validate_repository_name(owner, "owner")
        repo = GitHubClient._validate_repository_name(repo, "repository")
        GitHubClient._validate_pull_number(pull_number)

        pull_request = self.github_client.get_pull_request(
            owner,
            repo,
            pull_number,
        )

        head_owner, head_repo, head_sha, title = self._validate_metadata(pull_request)

        html_url = pull_request["html_url"]

        modified_files = self.github_client.get_pull_request_files(
            owner,
            repo,
            pull_number,
        )

        skipped_non_python = 0
        skipped_removed = 0
        skipped_oversized = 0
        skipped_files: list[dict[str, str]] = []

        supported_statuses = {
            "added",
            "modified",
            "renamed",
            "copied",
            "changed",
        }

        eligible_python_files: list[str] = []

        # Validate all metadata and count eligible Python files first.
        for file_data in modified_files:
            if not isinstance(file_data, dict):
                raise GitHubAPIError(
                    "GitHub returned invalid Pull Request file metadata."
                )

            path = file_data.get("filename")
            status = file_data.get("status")

            if not isinstance(path, str) or not isinstance(status, str):
                raise GitHubAPIError(
                    "GitHub returned invalid Pull Request file metadata."
                )

            try:
                GitHubClient._validate_file_path(path)
            except (TypeError, ValueError) as exc:
                raise GitHubAPIError(
                    "GitHub returned an unsafe repository file path."
                ) from exc

            if status == "removed":
                skipped_removed += 1
                continue

            if status not in supported_statuses:
                raise GitHubAPIError("GitHub returned an unsupported file status.")

            if not path.lower().endswith(".py"):
                skipped_non_python += 1
                continue

            eligible_python_files.append(path)

        if len(eligible_python_files) > self.MAX_PYTHON_FILES:
            raise GitHubAPIError("Pull Request exceeds the maximum of 10 Python files.")

        analysis_files: list[dict[str, str]] = []
        total_characters = 0

        # Retrieve and analyze only fully validated files.
        for path in eligible_python_files:
            try:
                source_code = self.github_client.get_file_content(
                    head_owner,
                    head_repo,
                    path,
                    head_sha,
                )
            except GitHubFileTooLargeError:
                skipped_oversized += 1
                skipped_files.append(
                    {
                        "filename": path,
                        "reason": "file_too_large",
                    }
                )
                continue
            except GitHubAPIError as exc:
                raise GitHubAPIError(
                    f"Failed to retrieve Python file '{path}': {exc}"
                ) from exc

            if not isinstance(source_code, str) or not source_code:
                raise GitHubAPIError("GitHub returned invalid Python source code.")

            if len(source_code) > GitHubClient.MAX_FILE_CHARACTERS:
                skipped_oversized += 1
                skipped_files.append(
                    {
                        "filename": path,
                        "reason": "file_too_large",
                    }
                )
                continue

            total_characters += len(source_code)

            if total_characters > self.MAX_TOTAL_CHARACTERS:
                raise GitHubAPIError(
                    "Pull Request exceeds the maximum combined source size."
                )

            analysis_files.append(
                {
                    "filename": path,
                    "source_code": source_code,
                }
            )

        if not analysis_files:
            raise GitHubAPIError(
                "Pull Request does not contain analyzable Python files "
                "after skipping oversized files."
            )

        analysis = self.analysis_service.analyze_batch(analysis_files)

        return {
            "pull_request": {
                "owner": owner,
                "repository": repo,
                "number": pull_number,
                "title": title,
                "url": html_url,
                "head_sha": head_sha,
                "source_repository": f"{head_owner}/{head_repo}",
            },
            "analysis_status": ("partial" if skipped_oversized else "complete"),
            "files": {
                "analyzed": len(analysis_files),
                "analyzed_files": [
                    file_data["filename"] for file_data in analysis_files
                ],
                "skipped_non_python": skipped_non_python,
                "skipped_removed": skipped_removed,
                "skipped_oversized": skipped_oversized,
                "skipped_files": skipped_files,
            },
            "analysis": analysis,
        }
