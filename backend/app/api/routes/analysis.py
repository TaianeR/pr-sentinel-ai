from app.ai.provider_factory import create_ai_provider
from app.schemas.analysis import AnalysisRequest
from app.services.analysis_service import AnalysisService
from fastapi import APIRouter

router = APIRouter()
analysis_service = AnalysisService(ai_provider=create_ai_provider())


@router.post("/analyze")
def analyze_code(request: AnalysisRequest):
    return analysis_service.analyze(
        source_code=request.source_code,
        filename=request.filename,
    )
