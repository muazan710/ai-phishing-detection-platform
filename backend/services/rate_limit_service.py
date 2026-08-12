"""
Redis-backed Rate Limiting Service

Provides distributed rate limiting using Redis for production scalability.
Supports multiple rate limit strategies and prevents abuse of expensive operations.
"""

import os
import json
import time
from typing import Optional, Dict, Any
from datetime import datetime, timedelta

import redis
from redis.exceptions import RedisError, ConnectionError

# Rate limit configuration
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", None)
REDIS_DB = int(os.getenv("REDIS_DB", "0"))

# Default rate limits
DEFAULT_RATE_LIMIT = os.getenv("RATE_LIMIT", "10/minute")
VIRUSTOTAL_RATE_LIMIT = os.getenv("VIRUSTOTAL_RATE_LIMIT", "4/minute")  # VirusTotal free tier limit
AUTHENTICATED_RATE_LIMIT = os.getenv("AUTHENTICATED_RATE_LIMIT", "100/minute")


class RateLimitService:
    """
    Redis-backed rate limiting service for distributed deployments.
    """
    
    def __init__(self, redis_url: str = REDIS_URL, password: str = None, db: int = 0):
        """
        Initialize Redis connection for rate limiting.
        
        Args:
            redis_url: Redis connection URL
            password: Redis password (optional)
            db: Redis database number
        """
        try:
            self.redis_client = redis.from_url(
                redis_url,
                password=password,
                db=db,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=5,
                retry_on_timeout=True
            )
            # Test connection
            self.redis_client.ping()
            self.enabled = True
        except (ConnectionError, RedisError) as e:
            print(f"Redis connection failed: {e}. Falling back to in-memory rate limiting.")
            self.enabled = False
            self.redis_client = None
            # Fallback to in-memory storage
            self._in_memory_store: Dict[str, Dict] = {}
    
    def _parse_rate_limit(self, rate_limit: str) -> tuple:
        """
        Parse rate limit string like "10/minute" into (limit, period_seconds).
        
        Args:
            rate_limit: Rate limit string (e.g., "10/minute", "100/hour")
            
        Returns:
            tuple: (limit, period_seconds)
        """
        try:
            limit_str, period_str = rate_limit.split('/')
            limit = int(limit_str)
            
            period_map = {
                'second': 1,
                'minute': 60,
                'hour': 3600,
                'day': 86400
            }
            
            period = period_map.get(period_str.lower(), 60)
            return limit, period
        except (ValueError, AttributeError):
            # Default to 10/minute
            return 10, 60
    
    def _get_redis_key(self, identifier: str, operation: str = "default") -> str:
        """
        Generate Redis key for rate limiting.
        
        Args:
            identifier: Unique identifier (IP address, user ID, API key)
            operation: Operation type (default, virustotal, authenticated)
            
        Returns:
            str: Redis key
        """
        return f"ratelimit:{operation}:{identifier}"
    
    def check_rate_limit(
        self,
        identifier: str,
        rate_limit: str = DEFAULT_RATE_LIMIT,
        operation: str = "default"
    ) -> Dict[str, Any]:
        """
        Check if request is within rate limit.
        
        Args:
            identifier: Unique identifier (IP address, user ID, API key)
            rate_limit: Rate limit string (e.g., "10/minute")
            operation: Operation type for different rate limits
            
        Returns:
            dict: Rate limit status with remaining requests and reset time
        """
        limit, period = self._parse_rate_limit(rate_limit)
        key = self._get_redis_key(identifier, operation)
        
        if self.enabled and self.redis_client:
            return self._check_redis_rate_limit(key, limit, period)
        else:
            return self._check_in_memory_rate_limit(key, limit, period)
    
    def _check_redis_rate_limit(self, key: str, limit: int, period: int) -> Dict[str, Any]:
        """
        Check rate limit using Redis.
        
        Uses Redis INCR with expiration for atomic rate limiting.
        """
        try:
            pipe = self.redis_client.pipeline()
            
            # Get current count
            current = pipe.incr(key)
            
            # Set expiration on first request
            if current == 1:
                pipe.expire(key, period)
            
            # Execute pipeline
            results = pipe.execute()
            current_count = results[0]
            
            # Calculate reset time
            ttl = self.redis_client.ttl(key)
            reset_time = int(time.time()) + ttl if ttl > 0 else int(time.time()) + period
            
            remaining = max(0, limit - current_count)
            
            return {
                "allowed": current_count <= limit,
                "limit": limit,
                "remaining": remaining,
                "reset": reset_time,
                "current": current_count,
                "period": period
            }
            
        except RedisError as e:
            print(f"Redis error during rate limit check: {e}. Allowing request.")
            return {
                "allowed": True,
                "limit": limit,
                "remaining": limit,
                "reset": int(time.time()) + period,
                "current": 0,
                "period": period
            }
    
    def _check_in_memory_rate_limit(self, key: str, limit: int, period: int) -> Dict[str, Any]:
        """
        Check rate limit using in-memory storage (fallback).
        
        Note: This is not distributed and should only be used for development.
        """
        now = time.time()
        
        # Clean up expired entries
        self._cleanup_in_memory()
        
        # Get or create entry
        if key not in self._in_memory_store:
            self._in_memory_store[key] = {
                "count": 0,
                "reset_time": now + period
            }
        
        entry = self._in_memory_store[key]
        
        # Reset if period expired
        if now >= entry["reset_time"]:
            entry["count"] = 0
            entry["reset_time"] = now + period
        
        # Increment count
        entry["count"] += 1
        
        remaining = max(0, limit - entry["count"])
        
        return {
            "allowed": entry["count"] <= limit,
            "limit": limit,
            "remaining": remaining,
            "reset": int(entry["reset_time"]),
            "current": entry["count"],
            "period": period
        }
    
    def _cleanup_in_memory(self):
        """Clean up expired in-memory rate limit entries."""
        now = time.time()
        expired_keys = [
            key for key, entry in self._in_memory_store.items()
            if now >= entry["reset_time"]
        ]
        for key in expired_keys:
            del self._in_memory_store[key]
    
    def reset_rate_limit(self, identifier: str, operation: str = "default"):
        """
        Reset rate limit for a specific identifier.
        
        Args:
            identifier: Unique identifier
            operation: Operation type
        """
        key = self._get_redis_key(identifier, operation)
        
        if self.enabled and self.redis_client:
            try:
                self.redis_client.delete(key)
            except RedisError as e:
                print(f"Redis error during rate limit reset: {e}")
        else:
            if key in self._in_memory_store:
                del self._in_memory_store[key]
    
    def get_rate_limit_status(self, identifier: str, operation: str = "default") -> Optional[Dict[str, Any]]:
        """
        Get current rate limit status without incrementing.
        
        Args:
            identifier: Unique identifier
            operation: Operation type
            
        Returns:
            dict: Current rate limit status or None if not found
        """
        key = self._get_redis_key(identifier, operation)
        
        if self.enabled and self.redis_client:
            try:
                current = self.redis_client.get(key)
                ttl = self.redis_client.ttl(key)
                
                if current is None:
                    return None
                
                limit, period = self._parse_rate_limit(DEFAULT_RATE_LIMIT)
                reset_time = int(time.time()) + ttl if ttl > 0 else int(time.time()) + period
                
                return {
                    "current": int(current),
                    "limit": limit,
                    "remaining": max(0, limit - int(current)),
                    "reset": reset_time,
                    "period": period
                }
            except RedisError as e:
                print(f"Redis error during rate limit status check: {e}")
                return None
        else:
            if key in self._in_memory_store:
                entry = self._in_memory_store[key]
                limit, period = self._parse_rate_limit(DEFAULT_RATE_LIMIT)
                return {
                    "current": entry["count"],
                    "limit": limit,
                    "remaining": max(0, limit - entry["count"]),
                    "reset": int(entry["reset_time"]),
                    "period": period
                }
            return None


# Global rate limit service instance
_rate_limit_service: Optional[RateLimitService] = None


def get_rate_limit_service() -> RateLimitService:
    """
    Get or create the global rate limit service instance.
    
    Returns:
        RateLimitService: Global rate limit service instance
    """
    global _rate_limit_service
    if _rate_limit_service is None:
        _rate_limit_service = RateLimitService()
    return _rate_limit_service


def check_virustotal_rate_limit(identifier: str) -> Dict[str, Any]:
    """
    Check VirusTotal-specific rate limit to prevent cost bomb.
    
    VirusTotal free tier has strict rate limits (4 requests/minute).
    This function enforces those limits to prevent abuse.
    
    Args:
        identifier: Unique identifier (IP address, user ID, API key)
        
    Returns:
        dict: Rate limit status
    """
    service = get_rate_limit_service()
    return service.check_rate_limit(identifier, VIRUSTOTAL_RATE_LIMIT, "virustotal")


def check_authenticated_rate_limit(identifier: str) -> Dict[str, Any]:
    """
    Check rate limit for authenticated users (higher limits).
    
    Args:
        identifier: Unique identifier (user ID, API key)
        
    Returns:
        dict: Rate limit status
    """
    service = get_rate_limit_service()
    return service.check_rate_limit(identifier, AUTHENTICATED_RATE_LIMIT, "authenticated")


def check_default_rate_limit(identifier: str) -> Dict[str, Any]:
    """
    Check default rate limit for unauthenticated users.
    
    Args:
        identifier: Unique identifier (IP address)
        
    Returns:
        dict: Rate limit status
    """
    service = get_rate_limit_service()
    return service.check_rate_limit(identifier, DEFAULT_RATE_LIMIT, "default")
