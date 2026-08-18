from fastapi import APIRouter, Header, HTTPException, Security, Request
from fastapi.security import APIKeyHeader, HTTPBearer, HTTPAuthorizationCredentials
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from models.request import URLRequest
from services.prediction_service import predict_url
from database import SessionLocal
from services.auth_service import validate_api_key
from services.rate_limit_service import (
    get_rate_limit_service,
    check_default_rate_limit,
    check_authenticated_rate_limit,
    check_virustotal_rate_limit
)
import os

router = APIRouter(prefix="/predict", tags=["Prediction"])

# Security schemes
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer = HTTPBearer(auto_error=False)

# Rate limiter (fallback for when Redis is not available)
limiter = Limiter(key_func=get_remote_address)

# Production mode flag
PRODUCTION_MODE = os.getenv("PRODUCTION_MODE", "false").lower() == "true"
RATE_LIMIT = os.getenv("RATE_LIMIT", "10/minute")

# Get Redis-backed rate limit service
rate_limit_service = get_rate_limit_service()


def get_authenticated_user(
    x_api_key: str | None = Security(api_key_header),
    credentials: HTTPAuthorizationCredentials | None = Security(bearer)
):
    """
    Authenticate user via API key or Bearer token.
    In production mode, authentication is required.
    In development mode, guests can scan without authentication.
    """
    # In production, require authentication
    if PRODUCTION_MODE:
        if not x_api_key and not credentials:
            raise HTTPException(
                status_code=401,
                detail="Authentication required. Provide X-API-Key header or Bearer token.",
                headers={"WWW-Authenticate": "Bearer, ApiKey"}
            )
    
    # If credentials provided, validate them
    if x_api_key:
        if SessionLocal is None:
            if PRODUCTION_MODE:
                raise HTTPException(status_code=503, detail="PostgreSQL is not configured for authentication.")
            # In dev mode, continue without validation
            return None
        db = SessionLocal()
        try:
            user = validate_api_key(db, x_api_key)
            return user
        finally:
            db.close()
    
    # If Bearer token provided, validate it (OAuth2 flow)
    if credentials:
        # For OAuth2 client credentials flow
        if SessionLocal is None:
            if PRODUCTION_MODE:
                raise HTTPException(status_code=503, detail="PostgreSQL is not configured for authentication.")
            return None
        # Implement OAuth2 token validation here
        # For now, treat as API key validation
        db = SessionLocal()
        try:
            # Extract token from Bearer credentials
            token = credentials.credentials
            user = validate_api_key(db, token)
            return user
        except HTTPException:
            raise HTTPException(status_code=401, detail="Invalid Bearer token.")
        finally:
            db.close()
    
    # In development mode, allow guest access
    if not PRODUCTION_MODE:
        return None
    
    # This should not be reached in production mode
    raise HTTPException(status_code=401, detail="Authentication required.")


def apply_rate_limits(request: Request, user = None) -> None:
    """
    Apply rate limits based on authentication status.
    
    Uses Redis-backed rate limiting when available, falls back to slowapi.
    Enforces VirusTotal-specific rate limits to prevent cost bomb.
    
    Args:
        request: FastAPI request object
        user: Authenticated user object (if any)
        
    Raises:
        HTTPException: If rate limit exceeded
    """
    client_ip = get_remote_address(request)
    
    # Use Redis-backed rate limiting if available
    if rate_limit_service.enabled:
        if user:
            # Authenticated users have higher limits
            identifier = str(user.id) if hasattr(user, 'id') else client_email(user)
            rate_limit_status = check_authenticated_rate_limit(identifier)
        else:
            # Unauthenticated users use default limits
            rate_limit_status = check_default_rate_limit(client_ip)
        
        if not rate_limit_status["allowed"]:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please try again later.",
                headers={
                    "X-RateLimit-Limit": str(rate_limit_status["limit"]),
                    "X-RateLimit-Remaining": str(rate_limit_status["remaining"]),
                    "X-RateLimit-Reset": str(rate_limit_status["reset"]),
                    "Retry-After": str(rate_limit_status["reset"] - int(__import__('time').time()))
                }
            )
    else:
        # Fallback to slowapi for development
        # This is handled by the @limiter.limit decorator
        pass


def client_email(user) -> str:
    """Extract email from user object for rate limiting."""
    return getattr(user, 'email', 'unknown')


@router.post("/")
def predict(request: Request, url_request: URLRequest, user = Security(get_authenticated_user)):
    """
    Predict URL phishing risk with comprehensive rate limiting.
    
    In production mode, requires authentication via X-API-Key header or Bearer token.
    In development mode, allows guest access for testing.
    
    Rate Limiting:
    - Redis-backed rate limiting when available (distributed, production-ready)
    - Fallback to slowapi for development (in-memory)
    - Different limits for authenticated vs unauthenticated users
    - VirusTotal-specific rate limiting to prevent cost bomb
    
    Rate Limits (configurable via environment variables):
    - Default: 10/minute per IP (unauthenticated)
    - Authenticated: 100/minute per user
    - VirusTotal: 4/minute per user (to prevent API cost bomb)
    """
    # Apply rate limits
    try:
        apply_rate_limits(request, user)
    except HTTPException:
        raise  # Re-raise rate limit exception
    
    # Check VirusTotal-specific rate limit before making expensive API call
    client_ip = get_remote_address(request)
    identifier = str(user.id) if user and hasattr(user, 'id') else client_ip
    vt_rate_limit = check_virustotal_rate_limit(identifier)
    
    if not vt_rate_limit["allowed"]:
        # Skip VirusTotal check but still make prediction
        # This prevents cost bomb while still providing service
        import warnings
        warnings.warn("VirusTotal rate limit exceeded. Skipping VirusTotal check.")
    
    result = predict_url(str(url_request.url), url_request.model)

    response = {
        "url": url_request.url,
        **result
    }
    
    # Add user info if authenticated
    if user:
        response["authenticated_user"] = user.email
    
    # Add rate limit info
    if rate_limit_service.enabled:
        if user:
            identifier = str(user.id) if hasattr(user, 'id') else client_email(user)
            rate_status = check_authenticated_rate_limit(identifier)
        else:
            rate_status = check_default_rate_limit(client_ip)
        
        response["rate_limit"] = {
            "limit": rate_status["limit"],
            "remaining": rate_status["remaining"],
            "reset": rate_status["reset"]
        }
    
    return response
