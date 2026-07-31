"""
Rate-Limited Prediction Endpoint
---------------------------------
Adds rate limiting to the predict endpoint using slowapi.
"""

from fastapi import APIRouter, Header, HTTPException, Request
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from pydantic import BaseModel, Field, HttpUrl, validator
import time
import structlog

from services.prediction_service import predict_url
from database import SessionLocal
from services.auth_service import validate_api_key
from security.ssrf_protection import comprehensive_url_validation
from api.metrics import record_prediction_request, record_prediction_duration, record_model_confidence, record_rate_limit_hit

router = APIRouter(prefix="/predict", tags=["Prediction"])
logger = structlog.get_logger()

# Rate limiter: 10 requests per minute per IP
# Limiter is configured in main.py on the FastAPI app
limiter = Limiter(key_func=get_remote_address)


class ValidatedURLRequest(BaseModel):
    """Request model with comprehensive validation."""
    url: str = Field(..., min_length=1, max_length=2048, description="URL to analyze")
    model: str = Field(default="ensemble", description="Model to use: ensemble, extra_trees, random_forest, hist_gradient_boosting, logistic_regression, xgboost")
    
    @validator('url')
    def validate_url_security(cls, v):
        """Validate URL for security issues."""
        is_valid, error = comprehensive_url_validation(v)
        if not is_valid:
            raise ValueError(error)
        return v


@router.post("/")
@limiter.limit("10/minute")  # 10 requests per minute per IP
def predict(http_request: Request, request: ValidatedURLRequest, x_api_key: str | None = Header(default=None)):
    """
    Predict phishing URL with rate limiting and security validation.
    
    Rate limit: 10 requests per minute per IP address.
    """
    start_time = time.time()
    client_ip = get_remote_address(http_request)
    
    logger.info(
        "prediction_request",
        url=request.url,
        model=request.model,
        client_ip=client_ip,
        has_api_key=x_api_key is not None
    )
    
    try:
        # Guests can scan normally. A supplied key is checked and recorded for members.
        if x_api_key:
            if SessionLocal is None:
                logger.warning("api_key_validation_failed", reason="database_not_configured")
                raise HTTPException(status_code=503, detail="Database is not configured for API-key authentication.")
            db = SessionLocal()
            try:
                validate_api_key(db, x_api_key)
                logger.info("api_key_validated", client_ip=client_ip)
            except HTTPException as e:
                logger.warning("api_key_validation_failed", reason=str(e.detail), client_ip=client_ip)
                raise
            finally:
                db.close()
        
        result = predict_url(str(request.url), request.model)
        
        # Record metrics
        duration = time.time() - start_time
        record_prediction_request(status="success")
        record_prediction_duration(duration)
        record_model_confidence(result.get("confidence", 0))
        
        logger.info(
            "prediction_success",
            url=request.url,
            prediction=result.get("prediction"),
            confidence=result.get("confidence"),
            risk_level=result.get("risk_level"),
            duration=duration
        )
        
        return {
            "url": request.url,
            **result
        }
        
    except RateLimitExceeded:
        record_rate_limit_hit()
        logger.warning("rate_limit_exceeded", client_ip=client_ip)
        raise
    except HTTPException as e:
        record_prediction_request(status="error")
        logger.error("prediction_failed", error=str(e.detail), client_ip=client_ip)
        raise
    except Exception as e:
        record_prediction_request(status="error")
        logger.error("prediction_error", error=str(e), client_ip=client_ip)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get("/health")
@limiter.limit("30/minute")  # Higher limit for health checks
def health(request: Request):
    """Health check endpoint with rate limiting."""
    return {
        "status": "healthy",
        "service": "AI Security Intelligence Platform V2",
        "version": "2.0.0"
    }
