"""
SSRF Protection Utilities
-------------------------
Prevents Server-Side Request Forgery by blocking internal IP addresses
in DNS/WHOIS lookups and URL resolution.
"""

import ipaddress
import re
import socket
from typing import Optional, Set
from urllib.parse import urlparse


# Internal/private IP ranges to block
PRIVATE_IP_RANGES = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),  # Link-local
    ipaddress.ip_network('100.64.0.0/10'),  # Carrier-grade NAT
    ipaddress.ip_network('192.0.0.0/24'),  # IANA IPv4 Special Purpose Address
    ipaddress.ip_network('192.0.2.0/24'),  # TEST-NET-1
    ipaddress.ip_network('198.51.100.0/24'),  # TEST-NET-2
    ipaddress.ip_network('203.0.113.0/24'),  # TEST-NET-3
    ipaddress.ip_network('240.0.0.0/4'),  # Reserved
    ipaddress.ip_network('255.255.255.255/32'),  # Broadcast
    ipaddress.ip_network('::1/128'),  # IPv6 localhost
    ipaddress.ip_network('fc00::/7'),  # IPv6 private
    ipaddress.ip_network('fe80::/10'),  # IPv6 link-local
    ipaddress.ip_network('ff00::/8'),  # IPv6 multicast
]

# Blocked hostnames (local/internal variants)
BLOCKED_HOSTNAMES = {
    'localhost',
    '127.0.0.1',
    '0.0.0.0',
    '::1',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
}

# Suspicious TLDs often used for internal testing
SUSPICIOUS_TLDS = {
    'test',
    'example',
    'invalid',
    'localhost',
}

# Allowed URL schemes
ALLOWED_SCHEMES = {'http', 'https'}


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


def check_hostname_for_ssrf(hostname: str) -> tuple[bool, Optional[str]]:
    """
    Check if a hostname resolves to an internal IP address.
    
    This performs DNS resolution to detect SSRF attempts via DNS rebinding.
    
    Args:
        hostname: Hostname to check
        
    Returns:
        Tuple of (is_safe, error_message)
    """
    # Remove port if present
    hostname = hostname.split(':')[0]
    
    # Check for blocked hostnames
    if hostname.lower() in BLOCKED_HOSTNAMES:
        return False, f"Blocked hostname: {hostname}"
    
    # Check for suspicious TLDs
    tld = hostname.split('.')[-1].lower()
    if tld in SUSPICIOUS_TLDS:
        return False, f"Suspicious TLD blocked: {tld}"
    
    # Check if hostname is a literal IP address
    try:
        ip = ipaddress.ip_address(hostname)
        if is_internal_ip(hostname):
            return False, f"Internal IP address blocked: {hostname}"
        return True, None
    except ValueError:
        # Hostname is a domain name, perform DNS resolution
        pass
    
    # Perform DNS resolution to check for internal IPs
    try:
        # Get all IP addresses for the hostname
        addr_info = socket.getaddrinfo(hostname, None)
        for addr in addr_info:
            ip_str = addr[4][0]  # IPv4 or IPv6 address
            if is_internal_ip(ip_str):
                return False, f"Hostname resolves to internal IP: {hostname} -> {ip_str}"
    except socket.gaierror:
        # DNS resolution failed - this is okay, just skip the check
        pass
    except socket.error as e:
        # Other socket errors - log but don't block
        return False, f"DNS resolution error: {str(e)}"
    
    return True, None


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
        
        if not hostname:
            return False, "URL has no hostname"
        
        # Remove port if present
        hostname = hostname.split(':')[0]
        
        # Check hostname for SSRF
        is_safe, error = check_hostname_for_ssrf(hostname)
        if not is_safe:
            return False, error
        
        # Check for file:// protocol (local file access)
        if parsed.scheme.lower() == 'file':
            return False, "file:// protocol blocked (local file access)"
        
        # Check for ftp:// protocol (unencrypted, potential SSRF)
        if parsed.scheme.lower() == 'ftp':
            return False, "ftp:// protocol blocked (unencrypted)"
        
        # Check for other dangerous protocols
        dangerous_schemes = {'gopher', 'dict', 'ldap', 'tftp', 'sftp', 'scp'}
        if parsed.scheme.lower() in dangerous_schemes:
            return False, f"{parsed.scheme}:// protocol blocked (potential SSRF)"
        
        # Check for URL encoding tricks that might bypass validation
        if '%' in hostname:
            # Decode and re-check
            try:
                from urllib.parse import unquote
                decoded_hostname = unquote(hostname)
                if decoded_hostname != hostname:
                    is_safe, error = check_hostname_for_ssrf(decoded_hostname)
                    if not is_safe:
                        return False, f"URL-encoded SSRF attempt blocked: {error}"
            except Exception:
                pass
        
        return True, None
        
    except Exception as e:
        return False, f"URL parsing error: {str(e)}"


def validate_url_scheme(url: str, allowed_schemes: Set[str] = None) -> tuple[bool, Optional[str]]:
    """
    Validate URL scheme against allowlist.
    
    Args:
        url: URL to validate
        allowed_schemes: Set of allowed schemes (default: ['http', 'https'])
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    if allowed_schemes is None:
        allowed_schemes = ALLOWED_SCHEMES
    
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        
        if not scheme:
            return False, "URL scheme is missing"
        
        if scheme not in allowed_schemes:
            return False, f"URL scheme '{scheme}' not allowed. Allowed: {', '.join(sorted(allowed_schemes))}"
        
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
    
    if len(url) < 1:
        return False, "URL cannot be empty"
    
    return True, None


def validate_url_characters(url: str) -> tuple[bool, Optional[str]]:
    """
    Validate URL characters to prevent injection attacks.
    
    Args:
        url: URL to validate
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    # Check for null bytes
    if '\x00' in url:
        return False, "URL contains null byte"
    
    # Check for control characters (except common whitespace)
    control_chars = set(range(0, 32)) - {9, 10, 13}  # Exclude tab, LF, CR
    if any(ord(c) in control_chars for c in url):
        return False, "URL contains control characters"
    
    return True, None


def comprehensive_url_validation(url: str) -> tuple[bool, Optional[str]]:
    """
    Perform comprehensive URL validation for security.
    
    This includes:
    - Length validation
    - Character validation
    - Scheme validation
    - SSRF protection (internal IPs, localhost, dangerous protocols)
    - DNS resolution checks
    
    Args:
        url: URL to validate
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    # Check length
    is_valid, error = validate_url_length(url)
    if not is_valid:
        return False, error
    
    # Check characters
    is_valid, error = validate_url_characters(url)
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
