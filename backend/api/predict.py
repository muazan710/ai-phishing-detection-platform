from fastapi import APIRouter, Header, HTTPException

from models.request import URLRequest
from services.prediction_service import predict_url
from database import SessionLocal
from services.auth_service import validate_api_key

router = APIRouter(prefix="/predict", tags=["Prediction"])


@router.post("/")
def predict(request: URLRequest, x_api_key: str | None = Header(default=None)):
    # Guests can scan normally. A supplied key is checked and recorded for members.
    if x_api_key:
        if SessionLocal is None:
            raise HTTPException(status_code=503, detail="PostgreSQL is not configured for API-key authentication.")
        db = SessionLocal()
        try:
            validate_api_key(db, x_api_key)
        finally:
            db.close()
    result = predict_url(str(request.url))

    return {
        "url": request.url,
        **result
    }
