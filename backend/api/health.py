from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "AI Security Intelligence Platform V2",
        "version": "2.0.0"
    }
