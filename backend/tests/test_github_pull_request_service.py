import pytest
from app.github.client import (
    GitHubAPIError,
    GitHubFileTooLargeError,
)
from app.github.pull_request_service import GitHubPullRequestService


class FakeGitHubClient:
    def __init__(self, files=None, source_code="print('safe')"):
        self.files = files or []
        self.source_code = source_code
        self.content_requests = []

    def get_pull_request(self, owner, repo, pull_number):
        return {
            "number": pull_number,
            "title": "Security improvement",
            "html_url": f"https://github.com/{owner}/{repo}/pull/{pull_number}",
            "head": {
                "sha": "a" * 40,
                "repo": {
                    "full_name": "fork-owner/fork-repo",
                },
            },
        }

    def get_pull_request_files(self, owner, repo, pull_number):
        return self.files

    def get_file_content(self, owner, repo, path, commit_sha):
        self.content_requests.append((owner, repo, path, commit_sha))
        return self.source_code


class FakeAnalysisService:
    def __init__(self):
        self.received_files = None

    def analyze_batch(self, files):
        self.received_files = files

        return {
            "files_analyzed": len(files),
            "findings": [],
            "risk": {"level": "low"},
        }


@pytest.fixture
def pull_request_files():
    return [
        {
            "filename": "backend/main.py",
            "status": "modified",
        },
        {
            "filename": "README.md",
            "status": "modified",
        },
        {
            "filename": "backend/old.py",
            "status": "removed",
        },
    ]


def test_analyze_pull_request_supports_forks_and_skips_other_files(
    pull_request_files,
):
    github_client = FakeGitHubClient(files=pull_request_files)
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    result = service.analyze("owner", "repo", 12)

    assert result["pull_request"]["number"] == 12
    assert result["pull_request"]["source_repository"] == "fork-owner/fork-repo"
    assert result["analysis_status"] == "complete"

    assert result["files"] == {
        "analyzed": 1,
        "analyzed_files": ["backend/main.py"],
        "skipped_non_python": 1,
        "skipped_removed": 1,
        "skipped_oversized": 0,
        "skipped_files": [],
    }

    assert github_client.content_requests == [
        (
            "fork-owner",
            "fork-repo",
            "backend/main.py",
            "a" * 40,
        )
    ]

    assert analysis_service.received_files == [
        {
            "filename": "backend/main.py",
            "source_code": "print('safe')",
        }
    ]

    assert result["analysis"]["files_analyzed"] == 1


def test_analyze_pull_request_rejects_more_than_ten_python_files():
    files = [
        {
            "filename": f"module_{index}.py",
            "status": "modified",
        }
        for index in range(11)
    ]

    github_client = FakeGitHubClient(files=files)
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(GitHubAPIError, match="maximum of 10"):
        service.analyze("owner", "repo", 12)

    assert github_client.content_requests == []
    assert analysis_service.received_files is None


def test_analyze_pull_request_rejects_more_than_ten_files_even_if_some_are_oversized():
    files = [
        {
            "filename": f"module_{index}.py",
            "status": "modified",
        }
        for index in range(11)
    ]

    class OversizedFirstFileGitHubClient(FakeGitHubClient):
        def get_file_content(self, owner, repo, path, commit_sha):
            self.content_requests.append((owner, repo, path, commit_sha))

            if path == "module_0.py":
                raise GitHubFileTooLargeError(
                    "GitHub file exceeds the maximum supported size."
                )

            return self.source_code

    github_client = OversizedFirstFileGitHubClient(files=files)
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(GitHubAPIError, match="maximum of 10"):
        service.analyze("owner", "repo", 12)

    assert github_client.content_requests == []
    assert analysis_service.received_files is None


def test_analyze_pull_request_rejects_unsafe_file_paths():
    github_client = FakeGitHubClient(
        files=[
            {
                "filename": "../outside.py",
                "status": "modified",
            }
        ]
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(GitHubAPIError, match="unsafe"):
        service.analyze("owner", "repo", 12)

    assert github_client.content_requests == []
    assert analysis_service.received_files is None


def test_analyze_pull_request_rejects_when_no_python_files_exist():
    github_client = FakeGitHubClient(
        files=[
            {
                "filename": "README.md",
                "status": "modified",
            },
            {
                "filename": "old.py",
                "status": "removed",
            },
        ]
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(
        GitHubAPIError,
        match="does not contain analyzable Python files",
    ):
        service.analyze("owner", "repo", 12)

    assert github_client.content_requests == []
    assert analysis_service.received_files is None


def test_analyze_pull_request_rejects_invalid_commit_sha():
    class InvalidShaGitHubClient(FakeGitHubClient):
        def get_pull_request(self, owner, repo, pull_number):
            data = super().get_pull_request(owner, repo, pull_number)
            data["head"]["sha"] = "invalid-sha"
            return data

    github_client = InvalidShaGitHubClient(
        files=[
            {
                "filename": "main.py",
                "status": "modified",
            }
        ]
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(GitHubAPIError, match="commit SHA"):
        service.analyze("owner", "repo", 12)

    assert github_client.content_requests == []
    assert analysis_service.received_files is None


def test_analyze_pull_request_skips_oversized_file_and_analyzes_remaining_files():
    github_client = FakeGitHubClient(
        files=[
            {
                "filename": "large.py",
                "status": "modified",
            },
            {
                "filename": "main.py",
                "status": "modified",
            },
        ]
    )

    class OversizedFileGitHubClient(FakeGitHubClient):
        def get_file_content(self, owner, repo, path, commit_sha):
            self.content_requests.append((owner, repo, path, commit_sha))

            if path == "large.py":
                return "x" * 100_001

            return "print('safe')"

    github_client = OversizedFileGitHubClient(files=github_client.files)
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    result = service.analyze("owner", "repo", 12)

    assert result["analysis_status"] == "partial"

    assert result["files"] == {
        "analyzed": 1,
        "analyzed_files": ["main.py"],
        "skipped_non_python": 0,
        "skipped_removed": 0,
        "skipped_oversized": 1,
        "skipped_files": [
            {
                "filename": "large.py",
                "reason": "file_too_large",
            }
        ],
    }

    assert analysis_service.received_files == [
        {
            "filename": "main.py",
            "source_code": "print('safe')",
        }
    ]


def test_analyze_pull_request_rejects_when_all_python_files_are_oversized():
    github_client = FakeGitHubClient(
        files=[
            {
                "filename": "large.py",
                "status": "modified",
            }
        ],
        source_code="x" * 100_001,
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(
        GitHubAPIError,
        match="after skipping oversized files",
    ):
        service.analyze("owner", "repo", 12)

    assert len(github_client.content_requests) == 1
    assert analysis_service.received_files is None


def test_analyze_pull_request_rejects_excessive_combined_size():
    files = [
        {
            "filename": f"module_{index}.py",
            "status": "modified",
        }
        for index in range(6)
    ]

    github_client = FakeGitHubClient(
        files=files,
        source_code="x" * 90_000,
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(GitHubAPIError, match="combined source size"):
        service.analyze("owner", "repo", 12)

    assert len(github_client.content_requests) == 6
    assert analysis_service.received_files is None


def test_analyze_pull_request_skips_github_file_too_large_exception():
    class OversizedFileGitHubClient(FakeGitHubClient):
        def get_file_content(self, owner, repo, path, commit_sha):
            self.content_requests.append((owner, repo, path, commit_sha))

            if path == "backend/large_module.py":
                raise GitHubFileTooLargeError(
                    "GitHub file exceeds the maximum supported size."
                )

            return "print('safe')"

    github_client = OversizedFileGitHubClient(
        files=[
            {
                "filename": "backend/large_module.py",
                "status": "modified",
            },
            {
                "filename": "backend/main.py",
                "status": "modified",
            },
        ]
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    result = service.analyze("owner", "repo", 12)

    assert result["analysis_status"] == "partial"
    assert result["files"]["analyzed"] == 1
    assert result["files"]["analyzed_files"] == ["backend/main.py"]
    assert result["files"]["skipped_oversized"] == 1
    assert result["files"]["skipped_files"] == [
        {
            "filename": "backend/large_module.py",
            "reason": "file_too_large",
        }
    ]

    assert analysis_service.received_files == [
        {
            "filename": "backend/main.py",
            "source_code": "print('safe')",
        }
    ]


def test_analyze_pull_request_does_not_skip_other_github_api_errors():
    class FailingGitHubClient(FakeGitHubClient):
        def get_file_content(self, owner, repo, path, commit_sha):
            self.content_requests.append((owner, repo, path, commit_sha))
            raise GitHubAPIError("GitHub authentication failed.")

    github_client = FailingGitHubClient(
        files=[
            {
                "filename": "backend/main.py",
                "status": "modified",
            }
        ]
    )
    analysis_service = FakeAnalysisService()

    service = GitHubPullRequestService(
        github_client=github_client,
        analysis_service=analysis_service,
    )

    with pytest.raises(
        GitHubAPIError,
        match=r"backend/main\.py.*authentication failed",
    ) as exc_info:
        service.analyze("owner", "repo", 12)

    assert isinstance(exc_info.value.__cause__, GitHubAPIError)
    assert str(exc_info.value.__cause__) == "GitHub authentication failed."
    assert analysis_service.received_files is None
