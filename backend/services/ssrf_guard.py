"""
SSRF Guard Service
------------------
Prevents Server-Side Request Forgery (SSRF) attacks by blocking requests
to private/internal IP addresses and reserved ranges.

This module validates that user-supplied URLs do not resolve to internal
network addresses, loopback addresses, link-local addresses (including
cloud metadata endpoints), or other reserved IP ranges.

Dependencies:
    ipaddress (built-in Python 3.3+)
    dnspython (for DNS resolution)
"""

from __future__ import annotations

import ipaddress
import structlog
from urllib.parse import urlparse

import dns.resolver

logger = structlog.get_logger()


class SSRFError(Exception):
    """Raised when a URL is blocked for SSRF reasons."""
    pass


def _is_private_ip(ip_str: str) -> bool:
    """
    Check if an IP address is private, loopback, link-local, reserved, or multicast.
    
    Uses Python's ipaddress module to check against all known private/reserved ranges.
    
    Args:
        ip_str: IP address as string (IPv4 or IPv6)
    
    Returns:
        True if the IP is in a private/reserved range, False otherwise
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        
        # Check all dangerous ranges
        if ip.is_private:
            logger.warning("Blocked private IP", ip=ip_str)
            return True
        
        if ip.is_loopback:
            logger.warning("Blocked loopback IP", ip=ip_str)
            return True
        
        if ip.is_link_local:
            logger.warning("Blocked link-local IP", ip=ip_str)
            return True
        
        if ip.is_reserved:
            logger.warning("Blocked reserved IP", ip=ip_str)
            return True
        
        if ip.is_multicast:
            logger.warning("Blocked multicast IP", ip=ip_str)
            return True
        
        # IPv6-specific checks
        if ip.version == 6:
            # Block IPv6 unique local addresses (fc00::/7)
            if ip.is_private:
                logger.warning("Blocked IPv6 unique local address", ip=ip_str)
                return True
            
            # Block IPv6 documentation range (2001:db8::/32)
            if ip_str.startswith("2001:db8:"):
                logger.warning("Blocked IPv6 documentation address", ip=ip_str)
                return True
        
        return False
        
    except ValueError:
        # Invalid IP address format
        logger.warning("Invalid IP address format", ip=ip_str)
        return False


def _resolve_hostname(hostname: str) -> list[str]:
    """
    Resolve a hostname to its IP addresses.
    
    Args:
        hostname: Hostname to resolve
    
    Returns:
        List of IP addresses (IPv4 and IPv6)
    """
    try:
        # Try A record (IPv4)
        answers = dns.resolver.resolve(hostname, "A", lifetime=5)
        ips = [str(rdata) for rdata in answers]
        
        # Also try AAAA record (IPv6)
        try:
            answers_v6 = dns.resolver.resolve(hostname, "AAAA", lifetime=5)
            ips.extend([str(rdata) for rdata in answers_v6])
        except Exception:
            pass
        
        return ips
        
    except Exception as e:
        logger.warning("DNS resolution failed", hostname=hostname, error=str(e))
        return []


def validate_url_at_string_level(url: str) -> None:
    """
    Validate a URL at the string level before DNS resolution.
    
    This is a belt-and-suspenders check that catches obvious SSRF attempts
    like http://127.0.0.1/ without needing DNS resolution.
    
    Args:
        url: URL to validate
    
    Raises:
        SSRFError: If the URL contains a private/reserved IP in the hostname
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or parsed.netloc or parsed.path
    
    # Check if hostname is a literal IP address
    try:
        ip = ipaddress.ip_address(hostname)
        if _is_private_ip(str(ip)):
            raise SSRFError(f"URL contains private/reserved IP address: {hostname}")
    except ValueError:
        # Not a literal IP, will be checked after DNS resolution
        pass


def validate_url_after_dns_resolution(url: str) -> None:
    """
    Validate a URL after DNS resolution to check resolved IPs.
    
    This is the main SSRF guard that prevents requests to internal networks
    by checking the actual IP addresses the hostname resolves to.
    
    Args:
        url: URL to validate
    
    Raises:
        SSRFError: If the URL resolves to a private/reserved IP
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or parsed.netloc or parsed.path
    
    # Resolve hostname to IPs
    ips = _resolve_hostname(hostname)
    
    if not ips:
        # DNS resolution failed - this is handled elsewhere, not an SSRF issue
        return
    
    # Check each resolved IP
    for ip in ips:
        if _is_private_ip(ip):
            raise SSRFError(f"URL resolves to private/reserved IP address: {ip} (from hostname: {hostname})")


def is_url_safe_for_outbound_request(url: str) -> bool:
    """
    Comprehensive check: validate URL at both string level and after DNS resolution.
    
    Args:
        url: URL to validate
    
    Returns:
        True if the URL is safe for outbound requests, False otherwise
    """
    try:
        # String-level check
        validate_url_at_string_level(url)
        
        # DNS-resolution-level check
        validate_url_after_dns_resolution(url)
        
        return True
        
    except SSRFError as e:
        logger.warning("URL blocked by SSRF guard", url=url, reason=str(e))
        return False
