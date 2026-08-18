from pydantic import BaseModel, field_validator, ValidationError
from security.ssrf_protection import comprehensive_url_validation


class URLRequest(BaseModel):
    url: str
    model: str = "ensemble"  # Default to ensemble

    @field_validator('url')
    @classmethod
    def validate_url(cls, v: str) -> str:
        """
        Comprehensive URL validation with SSRF protection.
        
        This validator performs:
        - Length validation (max 2048 characters)
        - Character validation (no null bytes or control characters)
        - Scheme validation (http/https only)
        - SSRF protection (internal IPs, localhost, dangerous protocols)
        - DNS resolution checks (prevents DNS rebinding attacks)
        """
        # Use comprehensive SSRF protection
        is_valid, error = comprehensive_url_validation(v)
        
        if not is_valid:
            raise ValueError(f"URL validation failed: {error}")
        
        return v