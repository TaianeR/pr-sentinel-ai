from app.api.routes.analysis import router as analysis_router
from app.api.routes.github import router as github_router
from app.middleware import RequestSizeLimitMiddleware
from fastapi import FastAPI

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
