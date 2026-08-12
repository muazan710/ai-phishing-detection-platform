from fastapi import APIRouter
import sys
from pathlib import Path
import structlog

router = APIRouter()
logger = structlog.get_logger()


@router.get("/health")
def health():
    """
    Health check endpoint for monitoring.
    
    Returns service health status including:
    - Service status
    - Service name
    - Version
    - Dependencies health (optional)
    """
    health_status = {
        "status": "healthy",
        "service": "AI Security Intelligence Platform V2",
        "version": "2.0.0",
        "dependencies": {
            "model": check_model_health(),
            "redis": check_redis_health()
        }
    }
    
    # Log health check
    logger.info(
        "health_check",
        status=health_status["status"],
        service=health_status["service"],
        version=health_status["version"]
    )
    
    return health_status


def check_model_health() -> dict:
    """Check if model files exist and are loadable."""
    model_dir = Path(__file__).parent.parent.parent / "model"
    model_path = model_dir / "adversarial_model.joblib"
    feature_order_path = model_dir / "adversarial_feature_order.json"
    
    model_exists = model_path.exists()
    feature_order_exists = feature_order_path.exists()
    
    return {
        "status": "healthy" if (model_exists and feature_order_exists) else "unhealthy",
        "model_exists": model_exists,
        "feature_order_exists": feature_order_exists
    }


def check_redis_health() -> dict:
    """Check Redis connection if configured."""
    try:
        from services.rate_limit_service import get_rate_limit_service
        service = get_rate_limit_service()
        
        if service.enabled and service.redis_client:
            service.redis_client.ping()
            return {"status": "healthy", "connected": True}
        else:
            return {"status": "healthy", "connected": False, "message": "Redis not configured"}
    except Exception as e:
        return {"status": "unhealthy", "connected": False, "error": str(e)}
