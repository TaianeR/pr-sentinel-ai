import logging

from app.ai.provider_factory import create_ai_provider
from app.config import settings
from app.github.client import GitHubAPIError, GitHubClient
from app.github.pull_request_service import GitHubPullRequestService
from app.schemas.github import GitHubPullRequestAnalysisRequest
from app.services.analysis_service import AnalysisService
from app.services.sarif_exporter import build_sarif
from fastapi import APIRouter, HTTPException, status
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)

router = APIRouter()

analysis_service = AnalysisService(
    ai_provider=create_ai_provider(),
)


def _analyze_pull_request(request: GitHubPullRequestAnalysisRequest):
    if not settings.github_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub integration is disabled.",
        )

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


@router.post("/github/pull-request")
def analyze_github_pull_request(
    request: GitHubPullRequestAnalysisRequest,
):
    """Analyze Python files from a GitHub Pull Request."""

    try:
        return _analyze_pull_request(request)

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


@router.post("/github/pull-request/sarif")
def analyze_github_pull_request_sarif(
    request: GitHubPullRequestAnalysisRequest,
):
    """Analyze a GitHub Pull Request and return SARIF 2.1.0."""

    try:
        result = _analyze_pull_request(request)

        analysis = result["analysis"]
        files = result["files"]

        properties = {
            "analysis_status": result["analysis_status"],
            "pull_request": result["pull_request"],
            "files": files,
        }

        artifacts = [
            {
                "filename": filename,
                "analysis_status": "analyzed",
            }
            for filename in files["analyzed_files"]
        ]

        artifacts.extend(
            {
                "filename": skipped_file["filename"],
                "analysis_status": "skipped",
                "skip_reason": skipped_file["reason"],
            }
            for skipped_file in files["skipped_files"]
        )

        report = build_sarif(
            findings=analysis["findings"],
            properties=properties,
            artifacts=artifacts,
        )

        return JSONResponse(
            content=report,
            media_type="application/sarif+json",
        )

    except GitHubAPIError as exc:
        logger.warning("GitHub Pull Request SARIF analysis failed: %s", exc)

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
