from app.ai.provider_factory import create_ai_provider
from app.schemas.analysis import AnalysisRequest, BatchAnalysisRequest
from app.services.analysis_service import AnalysisService
from app.services.sarif_exporter import build_sarif
from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter()
analysis_service = AnalysisService(ai_provider=create_ai_provider())


@router.post("/analyze")
def analyze_code(request: AnalysisRequest):
    return analysis_service.analyze(
        source_code=request.source_code,
        filename=request.filename,
    )


@router.post("/analyze/batch")
def analyze_batch(request: BatchAnalysisRequest):
    files = [
        {
            "filename": file.filename,
            "source_code": file.source_code,
        }
        for file in request.files
    ]

    return analysis_service.analyze_batch(files)


@router.post("/analyze/sarif")
def analyze_code_sarif(request: AnalysisRequest):
    analysis = analysis_service.analyze(
        source_code=request.source_code,
        filename=request.filename,
    )

    report = build_sarif(analysis["findings"])

    return JSONResponse(
        content=report,
        media_type="application/sarif+json",
    )


@router.post("/analyze/batch/sarif")
def analyze_batch_sarif(request: BatchAnalysisRequest):
    files = [
        {
            "filename": file.filename,
            "source_code": file.source_code,
        }
        for file in request.files
    ]

    analysis = analysis_service.analyze_batch(files)
    report = build_sarif(analysis["findings"])

    return JSONResponse(
        content=report,
        media_type="application/sarif+json",
    )
