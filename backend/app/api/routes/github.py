import logging

from app.ai.provider_factory import create_ai_provider
from app.config import settings
from app.github.client import GitHubAPIError, GitHubClient
from app.github.pull_request_service import GitHubPullRequestService
from app.schemas.github import GitHubPullRequestAnalysisRequest
from app.services.analysis_service import AnalysisService
from fastapi import APIRouter, HTTPException, status

logger = logging.getLogger(__name__)

router = APIRouter()

analysis_service = AnalysisService(
    ai_provider=create_ai_provider(),
)


@router.post("/github/pull-request")
def analyze_github_pull_request(
    request: GitHubPullRequestAnalysisRequest,
):
    """Analyze Python files from a GitHub Pull Request."""

    if not settings.github_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub integration is disabled.",
        )

    try:
        github_client = GitHubClient(settings)

        pull_request_service = GitHubPullRequestService(
            github_client=github_client,
            analysis_service=analysis_service,
        )

        return pull_request_service.analyze(
            owner=request.owner,
            repo=request.repo,
            pull_number=request.pull_number,
        )

    except GitHubAPIError as exc:
        logger.warning("GitHub Pull Request analysis failed: %s", exc)

        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    except RuntimeError as exc:
        logger.error("GitHub integration configuration error: %s", exc)

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub integration is unavailable.",
        ) from exc
