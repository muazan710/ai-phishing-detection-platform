"""
Domain Intelligence Service
-----------------------------
Free domain-age, WHOIS, and DNS/MX lookups. No paid API keys required.

Dependencies (add to requirements.txt):
    python-whois
    dnspython

Install:
    pip install python-whois dnspython
"""

from __future__ import annotations

import datetime
import ssl
from functools import lru_cache
from urllib.parse import urlparse

import dns.resolver
import requests
import whois


def extract_domain(url: str) -> str:
    """Pull the bare domain (e.g. 'example.com') out of a full URL."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    domain = parsed.netloc or parsed.path
    return domain.split(":")[0].lower().lstrip("www.")


def _first_date(value):
    """WHOIS creation_date can be a datetime, a list of datetimes, or None."""
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, datetime.datetime):
        return value
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day)
    return None


@lru_cache(maxsize=512)
def get_whois_info(domain: str) -> dict:
    """
    Returns:
        {
            "domain_age_days": int | None,
            "creation_year": int | None,
            "creation_date": str | None,
            "registrar": str | None,
            "whois_available": bool
        }
    Cached in-memory (per process) since WHOIS lookups are slow (~1-3s) and
    rate-limited by registrars. For multi-process deployments, swap lru_cache
    for a Redis cache with a TTL (e.g. 24h).
    """
    try:
        w = whois.whois(domain)
        created = _first_date(w.creation_date)

        if created is None:
            return {
                "domain_age_days": None,
                "creation_year": None,
                "creation_date": None,
                "registrar": getattr(w, "registrar", None),
                "whois_available": False,
            }

        age_days = (datetime.datetime.utcnow() - created).days
        return {
            "domain_age_days": max(age_days, 0),
            "creation_year": created.year,
            "creation_date": created.isoformat(),
            "registrar": getattr(w, "registrar", None),
            "whois_available": True,
        }
    except Exception:
        # WHOIS lookup can fail for many reasons (rate limits, unsupported TLD,
        # privacy-protected domains, network issues). Fail soft, not hard —
        # a missing WHOIS result should degrade the prediction, not crash it.
        return {
            "domain_age_days": None,
            "creation_year": None,
            "creation_date": None,
            "registrar": None,
            "whois_available": False,
        }


@lru_cache(maxsize=512)
def has_mx_record(domain: str) -> bool:
    """Checks whether the domain has a valid MX (mail exchange) DNS record.
    Phishing domains registered minutes ago very often have no mail setup."""
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=5)
        return len(answers) > 0
    except Exception:
        return False


@lru_cache(maxsize=512)
def resolves_dns(domain: str) -> bool:
    """Checks whether the domain resolves to an IP at all (A record)."""
    try:
        answers = dns.resolver.resolve(domain, "A", lifetime=5)
        return len(answers) > 0
    except Exception:
        return False


@lru_cache(maxsize=512)
def has_ns_record(domain: str) -> bool:
    """Checks whether the domain has NS (nameserver) DNS records."""
    try:
        answers = dns.resolver.resolve(domain, "NS", lifetime=5)
        return len(answers) > 0
    except Exception:
        return False


@lru_cache(maxsize=512)
def has_txt_record(domain: str) -> bool:
    """Checks whether the domain has TXT DNS records (e.g. SPF/domain
    verification records — legitimate businesses very often have these,
    freshly-registered phishing domains often don't)."""
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
        return len(answers) > 0
    except Exception:
        return False


@lru_cache(maxsize=512)
def has_valid_https(url: str) -> bool:
    """Checks whether the URL has a valid HTTPS certificate by attempting
    a TLS handshake. This is different from just checking the scheme —
    it validates that the certificate is actually trusted and valid.
    Phishing sites often use self-signed or expired certificates."""
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        hostname = parsed.hostname or parsed.netloc or parsed.path
        hostname = hostname.split(":")[0]
        
        # Try to connect with SSL verification
        response = requests.get(
            f"https://{hostname}",
            timeout=10,
            verify=True
        )
        return True
    except Exception:
        # Certificate invalid, expired, self-signed, or connection failed
        return False


def get_domain_intelligence(url: str) -> dict:
    """Single entry point: combines WHOIS + DNS/MX/NS/TXT + HTTPS cert validation
    into one dict for the feature extractor / prediction service to consume."""
    domain = extract_domain(url)
    whois_info = get_whois_info(domain)
    dns_resolves = resolves_dns(domain)

    # domain_exists is DIFFERENT from whois_available:
    #   - A domain can be real but have no public WHOIS data (cloud subdomains
    #     like *.appspot.com, privacy-protected registrations, some ccTLDs).
    #   - A domain can genuinely NOT EXIST: it doesn't resolve via DNS at all
    #     AND WHOIS has no record of it (never registered, or expired and
    #     released). That combination is a strong signal on its own — a URL
    #     pointing at a domain that isn't even registered is highly suspect
    #     (e.g. a phishing link sent before the attacker's domain propagated,
    #     or a dead/typo'd domain).
    domain_exists = dns_resolves or whois_info["whois_available"]

    # Check HTTPS certificate validity only if scheme is https
    parsed = urlparse(url if "://" in url else f"http://{url}")
    scheme = (parsed.scheme or "").lower()
    has_valid_https_cert = has_valid_https(url) if scheme == "https" else False

    return {
        "domain": domain,
        "domain_exists": domain_exists,
        "has_mx_record": has_mx_record(domain) if domain_exists else False,
        "has_ns_record": has_ns_record(domain) if domain_exists else False,
        "has_txt_record": has_txt_record(domain) if domain_exists else False,
        "dns_resolves": dns_resolves,
        "has_valid_https": has_valid_https_cert,
        **whois_info,
    }
