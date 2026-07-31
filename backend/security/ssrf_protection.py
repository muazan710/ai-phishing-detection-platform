"""
SSRF Protection Utilities
-------------------------
Prevents Server-Side Request Forgery by blocking internal IP addresses
in DNS/WHOIS lookups and URL resolution.
"""

import ipaddress
from typing import Optional
from urllib.parse import urlparse


# Internal/private IP ranges to block
PRIVATE_IP_RANGES = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),  # Link-local
    ipaddress.ip_network('::1/128'),  # IPv6 localhost
    ipaddress.ip_network('fc00::/7'),  # IPv6 private
    ipaddress.ip_network('fe80::/10'),  # IPv6 link-local
]


def is_internal_ip(ip_str: str) -> bool:
    """
    Check if an IP address is internal/private.
    
    Args:
        ip_str: IP address string
        
    Returns:
        True if IP is internal, False otherwise
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        for private_range in PRIVATE_IP_RANGES:
            if ip in private_range:
                return True
        return False
    except ValueError:
        # Invalid IP format, treat as external
        return False


def check_url_for_ssrf(url: str) -> tuple[bool, Optional[str]]:
    """
    Check if a URL contains internal IP addresses or other SSRF vectors.
    
    Args:
        url: URL to check
        
    Returns:
        Tuple of (is_safe, error_message)
        - is_safe: True if URL is safe, False if SSRF detected
        - error_message: Description of the SSRF issue if unsafe
    """
    try:
        parsed = urlparse(url)
        
        # Check hostname for IP addresses
        hostname = parsed.hostname or parsed.netloc
        
        # Remove port if present
        hostname = hostname.split(':')[0]
        
        # Check if hostname is an IP address
        try:
            ip = ipaddress.ip_address(hostname)
            if is_internal_ip(hostname):
                return False, f"Internal IP address blocked: {hostname}"
        except ValueError:
            # Hostname is a domain name, not an IP
            pass
        
        # Check for localhost variants
        if hostname.lower() in ['localhost', '127.0.0.1', '0.0.0.0', '::1']:
            return False, f"Localhost blocked: {hostname}"
        
        # Check for file:// protocol (local file access)
        if parsed.scheme.lower() == 'file':
            return False, "file:// protocol blocked (local file access)"
        
        # Check for ftp:// protocol (unencrypted, potential SSRF)
        if parsed.scheme.lower() == 'ftp':
            return False, "ftp:// protocol blocked (unencrypted)"
        
        return True, None
        
    except Exception as e:
        return False, f"URL parsing error: {str(e)}"


def validate_url_scheme(url: str, allowed_schemes: list[str] = None) -> tuple[bool, Optional[str]]:
    """
    Validate URL scheme against allowlist.
    
    Args:
        url: URL to validate
        allowed_schemes: List of allowed schemes (default: ['http', 'https'])
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    if allowed_schemes is None:
        allowed_schemes = ['http', 'https']
    
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        
        if not scheme:
            return False, "URL scheme is missing"
        
        if scheme not in allowed_schemes:
            return False, f"URL scheme '{scheme}' not allowed. Allowed: {', '.join(allowed_schemes)}"
        
        return True, None
        
    except Exception as e:
        return False, f"URL validation error: {str(e)}"


def validate_url_length(url: str, max_length: int = 2048) -> tuple[bool, Optional[str]]:
    """
    Validate URL length to prevent DoS via extremely long URLs.
    
    Args:
        url: URL to validate
        max_length: Maximum allowed URL length
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    if len(url) > max_length:
        return False, f"URL too long: {len(url)} characters (max: {max_length})"
    
    return True, None


def comprehensive_url_validation(url: str) -> tuple[bool, Optional[str]]:
    """
    Perform comprehensive URL validation for security.
    
    Args:
        url: URL to validate
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    # Check length
    is_valid, error = validate_url_length(url)
    if not is_valid:
        return False, error
    
    # Check scheme
    is_valid, error = validate_url_scheme(url)
    if not is_valid:
        return False, error
    
    # Check for SSRF
    is_valid, error = check_url_for_ssrf(url)
    if not is_valid:
        return False, error
    
    return True, None
