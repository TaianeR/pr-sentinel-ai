from pathlib import Path

from app.api.routes.analysis import router as analysis_router
from app.api.routes.github import router as github_router
from app.middleware import RequestSizeLimitMiddleware
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"

app = FastAPI(
    title="PR Sentinel AI",
    description="AI-powered GitHub Pull Request analysis platform.",
    version="0.1.0",
)

app.add_middleware(
    RequestSizeLimitMiddleware,
    max_body_size=1_000_000,
)

app.include_router(
    analysis_router,
    prefix="/api/v1",
    tags=["Code Analysis"],
)

app.include_router(
    github_router,
    prefix="/api/v1",
    tags=["GitHub Integration"],
)


@app.get("/")
async def root():
    index_file = FRONTEND_DIST / "index.html"

    if index_file.is_file():
        return FileResponse(index_file)

    return {
        "message": "Welcome to PR Sentinel AI",
        "project": "PR Sentinel AI",
        "version": "0.1.0",
        "status": "running",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "PR Sentinel AI",
        "version": "0.1.0",
    }


@app.get("/about")
async def about():
    return {
        "name": "PR Sentinel AI",
        "description": "AI-powered code review and risk analysis platform.",
        "features": [
            "GitHub Pull Request analysis",
            "Automated code review",
            "Security vulnerability detection",
            "AI-powered recommendations",
            "Code risk assessment",
        ],
    }


if FRONTEND_DIST.is_dir():
    app.mount(
        "/",
        StaticFiles(directory=FRONTEND_DIST, html=True),
        name="frontend",
    )
