"""
Feature Extractor Service
-----------------------------
Builds the exact 20-feature vector the model expects, in the exact order
defined by model/feature_order.json. This is the single source of truth
for "how do we turn a raw URL into model input."

SSRF SAFETY NOTE: this module fetches live pages and does live DNS/WHOIS
lookups on user-supplied URLs. Before calling extract_features(), the
caller MUST validate the URL (scheme allowlist http/https only, reject
private/internal IP ranges) — see Phase 4 security hardening. This file
assumes that validation already happened upstream (in the Pydantic model
/ predict route), it does not re-validate here.

Dependencies (add to requirements.txt):
    python-whois
    dnspython
    requests
    beautifulsoup4
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from difflib import SequenceMatcher
from urllib.parse import urlparse

from services.domain_intel import get_domain_intelligence
from services.page_content import get_content_features

# A small reference set of well-known legitimate domains, used only to
# compute a similarity proxy for typosquatting (e.g. "paypa1.com" vs "paypal.com").
# This is a SIMPLIFIED proxy for the original PhiUSIIL-style URLSimilarityIndex,
# which in research papers is computed against a much larger legitimate-URL
# corpus. Expand this list with your own curated corpus for better accuracy.
KNOWN_LEGITIMATE_DOMAINS = (
    "google.com", "facebook.com", "amazon.com", "microsoft.com", "apple.com",
    "paypal.com", "netflix.com", "instagram.com", "linkedin.com", "twitter.com",
    "x.com", "youtube.com", "wikipedia.org", "yahoo.com", "ebay.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com", "dropbox.com", "adobe.com",
    "github.com", "office.com", "outlook.com", "gmail.com", "whatsapp.com",
    "reddit.com", "tiktok.com", "spotify.com", "twitch.tv", "discord.com",
    "zoom.us", "slack.com", "notion.so", "figma.com", "canva.com",
)

# Whitelist: domains that are ALWAYS considered safe regardless of model prediction
# This prevents false positives on well-known legitimate platforms
WHITELISTED_DOMAINS = (
    "youtube.com", "youtu.be", "google.com", "google.co.in", "google.co.uk",
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "linkedin.com", "reddit.com", "tiktok.com", "spotify.com",
    "netflix.com", "amazon.com", "apple.com", "microsoft.com",
)

# Used when WHOIS lookup fails/returns nothing (common for cloud subdomains
# like *.appspot.com, *.herokuapp.com, *.github.io — WHOIS only covers the
# apex domain, not the subdomain). Defaulting to 0 would tell the model
# "registered today," a strong phishing signal, causing false positives on
# legitimate cloud-hosted sites. Instead we default to a neutral/old-ish
# value so an unknown age doesn't get treated as suspicious.
# NOTE: this should match roughly the median domain_age_days in your
# training dataset — check master_dataset.csv and adjust this constant.
UNKNOWN_DOMAIN_AGE_FALLBACK_DAYS = 1825  # ~5 years, a neutral non-alarming default
UNKNOWN_CREATION_YEAR_FALLBACK = 2020


def _shannon_entropy(s: str) -> float:
    """Standard Shannon entropy over the character distribution of a string."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _detect_typosquatting(domain: str) -> tuple[bool, str]:
    """
    Detect typosquatting attacks using multiple heuristics.
    Returns (is_typosquatting, matched_legitimate_domain).
    """
    domain = domain.lower()
    
    for legit in KNOWN_LEGITIMATE_DOMAINS:
        legit_lower = legit.lower()
        
        # Exact match - not typosquatting
        if domain == legit_lower:
            continue
            
        # Check if domain is a subdomain of legitimate domain
        if domain.endswith(f".{legit_lower}"):
            continue
            
        # Check if legitimate domain is a subdomain of this domain
        if legit_lower.endswith(f".{domain}"):
            continue
            
        # Levenshtein distance check for character substitutions/deletions/insertions
        # A distance of 1-2 characters is suspicious for similar-length domains
        if abs(len(domain) - len(legit_lower)) <= 2:
            distance = _levenshtein_distance(domain, legit_lower)
            if distance <= 2 and distance > 0:
                return True, legit_lower
        
        # Check for common typosquatting patterns
        # Character substitutions
        if _is_one_char_substitution(domain, legit_lower):
            return True, legit_lower
            
        # Character transpositions
        if _is_one_char_transposition(domain, legit_lower):
            return True, legit_lower
            
        # Missing character
        if _is_one_char_deletion(domain, legit_lower):
            return True, legit_lower
            
        # Extra character
        if _is_one_char_insertion(domain, legit_lower):
            return True, legit_lower
            
    return False, ""


def _levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    
    return previous_row[-1]


def _is_one_char_substitution(s1: str, s2: str) -> bool:
    """Check if strings differ by exactly one character substitution."""
    if len(s1) != len(s2):
        return False
    diff_count = sum(1 for a, b in zip(s1, s2) if a != b)
    return diff_count == 1


def _is_one_char_transposition(s1: str, s2: str) -> bool:
    """Check if strings differ by exactly one character transposition."""
    if len(s1) != len(s2):
        return False
    diff_count = sum(1 for a, b in zip(s1, s2) if a != b)
    return diff_count == 2  # Two differences means one transposition


def _is_one_char_deletion(s1: str, s2: str) -> bool:
    """Check if s1 can become s2 by deleting one character."""
    if len(s1) != len(s2) + 1:
        return False
    for i in range(len(s1)):
        if s1[:i] + s1[i+1:] == s2:
            return True
    return False


def _is_one_char_insertion(s1: str, s2: str) -> bool:
    """Check if s1 can become s2 by inserting one character."""
    return _is_one_char_deletion(s2, s1)


def _extract_redirect_parameters(query_string: str) -> dict:
    """Extract redirect-related parameters from query string."""
    redirect_params = {}
    if not query_string:
        return redirect_params
    
    # Common redirect parameter names
    redirect_keywords = [
        'redirect', 'url', 'next', 'return', 'goto', 'target', 'dest',
        'destination', 'link', 'callback', 'continue', 'forward', 'ref'
    ]
    
    for param in query_string.split('&'):
        if '=' in param:
            key, value = param.split('=', 1)
            key_lower = key.lower()
            if any(keyword in key_lower for keyword in redirect_keywords):
                redirect_params[key_lower] = value
    
    return redirect_params


def _detect_credential_harvesting(path: str, query_string: str) -> bool:
    """Detect credential harvesting patterns in path and query string."""
    credential_keywords = [
        'verify', 'confirm', 'account', 'login', 'signin', 'auth',
        'secure', 'update', 'password', 'credential', 'identity',
        'suspended', 'blocked', 'restore', 'recover', 'activate'
    ]
    
    full_path = f"{path}?{query_string}" if query_string else path
    full_path_lower = full_path.lower()
    
    return any(keyword in full_path_lower for keyword in credential_keywords)


def _has_malicious_redirect(query_string: str) -> bool:
    """Check if query string contains malicious redirect to external domain."""
    redirect_params = _extract_redirect_parameters(query_string)
    
    for key, value in redirect_params.items():
        # Check if redirect value contains http/https (external redirect)
        if 'http://' in value.lower() or 'https://' in value.lower():
            # Check if redirect goes to different domain
            try:
                redirect_url = urlparse(value)
                if redirect_url.hostname and redirect_url.hostname not in ['localhost', '127.0.0.1']:
                    return True
            except:
                pass
    
    return False


def _count_redirect_parameters(query_string: str) -> int:
    """Count number of redirect parameters in query string."""
    return len(_extract_redirect_parameters(query_string))


def _has_url_encoding(url: str) -> bool:
    """Check if URL contains percent-encoded characters."""
    return '%' in url


def _count_special_chars(path: str) -> int:
    """Count special characters in path that may indicate obfuscation."""
    special_chars = ['.', '-', '_', '~', '!', '*', "'", '(', ')', ';', ':', '@', '&', '=', '+', '$', ',', '/']
    return sum(1 for char in path if char in special_chars)


def _detect_subdomain_typosquatting(hostname: str) -> tuple[bool, str]:
    """
    Detect subdomain typosquatting (e.g., roblox.com.bi instead of roblox.com).
    This catches attacks where the attacker registers a similar domain in a different TLD.
    """
    hostname = hostname.lower()
    
    # Extract the main domain (remove www prefix if present)
    if hostname.startswith('www.'):
        hostname = hostname[4:]
    
    for legit in KNOWN_LEGITIMATE_DOMAINS:
        legit_lower = legit.lower()
        
        # Check if hostname ends with the legitimate domain plus extra TLD
        # e.g., roblox.com.bi ends with roblox.com
        if hostname.startswith(legit_lower):
            # Check if there's extra after the legitimate domain
            if len(hostname) > len(legit_lower):
                extra = hostname[len(legit_lower):]
                # If the extra starts with '.', it's a subdomain typosquatting
                if extra.startswith('.'):
                    return True, legit_lower
        
        # Check if legitimate domain is a substring of hostname
        # e.g., roblox.com.bi contains roblox.com
        if legit_lower in hostname:
            # Check if it's not an exact match or subdomain
            if hostname != legit_lower and not hostname.endswith(f".{legit_lower}"):
                # Check if the difference is in the TLD
                legit_parts = legit_lower.split('.')
                host_parts = hostname.split('.')
                if len(host_parts) >= 2 and len(legit_parts) >= 2:
                    # Compare second-level domains
                    if host_parts[-2] == legit_parts[0] and host_parts[-1] != legit_parts[1]:
                        return True, legit_lower
    
    return False, ""


def _is_suspicious_tld(hostname: str) -> bool:
    """Check if domain uses a suspicious TLD commonly used in phishing."""
    suspicious_tlds = {
        '.top', '.icu', '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.men',
        '.stream', '.download', '.win', '.bid', '.trade', '.vip', '.club',
        '.online', '.site', '.work', '.date', '.loan', '.racing', '.review',
        '.accountant', '.cricket', '.technology', '.science', '.webcam',
        '.zip', '.mov', '.party', '.gdn', '.asia', '.me', '.dev', '.app'
    }
    
    hostname = hostname.lower()
    for tld in suspicious_tlds:
        if hostname.endswith(tld):
            return True
    return False


def _has_numeric_subdomain(hostname: str) -> bool:
    """Check if subdomain starts with or contains numeric prefix."""
    parts = hostname.split('.')
    if len(parts) >= 2:
        subdomain = parts[0]
        # Check if subdomain is numeric or starts with number
        if subdomain.isdigit() or (subdomain and subdomain[0].isdigit()):
            return True
    return False


def _has_cgi_bin_path(path: str) -> bool:
    """Check if path contains cgi-bin, often used for malicious scripts."""
    path_lower = path.lower()
    return 'cgi-bin' in path_lower or 'cgi_bin' in path_lower


def _is_url_shortener(hostname: str) -> bool:
    """Check if domain is a known URL shortener service."""
    known_shorteners = {
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
        'buff.ly', 'rebrand.ly', 'short.io', 'cutt.ly', 'tiny.cc',
        'bl.ink', 'snip.ly', 'linktr.ee', 'rb.gy', 'short.link',
        'goo.su', 'clck.ru', 'vk.cc', 'lnkd.in', 'fb.me',
        'qr.ae', 'adf.ly', 'bc.vc', 'ity.im', 'v.gd'
    }
    
    hostname = hostname.lower()
    for shortener in known_shorteners:
        if hostname == shortener or hostname.endswith(f".{shortener}"):
            return True
    return False


def _has_brand_similarity(hostname: str) -> tuple[bool, str]:
    """
    Check if hostname contains brand keywords that might indicate impersonation.
    Returns (has_similarity, matched_brand).
    """
    brand_keywords = {
        'backup', 'secure', 'login', 'verify', 'account', 'support',
        'service', 'help', 'update', 'confirm', 'auth', 'signin',
        'restore', 'recovery', 'activate', 'suspended', 'blocked'
    }
    
    hostname = hostname.lower()
    for brand in brand_keywords:
        if brand in hostname:
            return True, brand
    
    return False, ""


def _url_similarity_index(domain: str) -> float:
    """Proxy for URLSimilarityIndex: highest string-similarity ratio (0-1)
    between this domain and any known legitimate domain. A LOW score close
    to 1.0 for a domain that ISN'T actually the real brand (e.g. paypa1.com
    vs paypal.com) is a strong typosquatting signal — this should be
    combined with an exact-match check downstream, not used alone."""
    best = 0.0
    for legit in KNOWN_LEGITIMATE_DOMAINS:
        ratio = SequenceMatcher(None, domain, legit).ratio()
        best = max(best, ratio)
    return round(best, 4)


def extract_features(url: str) -> dict:
    """
    Returns a dict with ALL 20 raw feature values, keyed by exact feature
    name from feature_order.json. Use build_feature_vector() to turn this
    into the ordered list the model actually consumes.
    """
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    scheme = (parsed.scheme or "").lower()
    query_string = parsed.query or ""

    domain_info = get_domain_intelligence(url)
    content_info = get_content_features(url)

    # Detect typosquatting (for rule-based override, not model feature)
    is_typosquatting, matched_legit = _detect_typosquatting(domain_info["domain"])
    
    # Detect subdomain typosquatting (e.g., roblox.com.bi)
    is_subdomain_typosquatting, subdomain_target = _detect_subdomain_typosquatting(hostname)
    
    # Path/query string analysis for adversarial detection
    has_malicious_redirect = _has_malicious_redirect(query_string)
    redirect_param_count = _count_redirect_parameters(query_string)
    has_credential_harvesting = _detect_credential_harvesting(path, query_string)
    has_url_encoding = _has_url_encoding(url)
    special_char_count = _count_special_chars(path)
    
    # Additional adversarial detection
    has_suspicious_tld = _is_suspicious_tld(hostname)
    has_numeric_subdomain = _has_numeric_subdomain(hostname)
    has_cgi_bin_path = _has_cgi_bin_path(path)
    is_url_shortener = _is_url_shortener(hostname)
    has_brand_similarity, brand_keyword = _has_brand_similarity(hostname)

    # Distinct entropy calculations for different URL components
    full_url = url if "://" in url else f"http://{url}"
    domain_and_path = f"{hostname}{path}"
    path_and_query = f"{path}{query_string}"
    
    # Note on HTTPS features:
    # Original training data had:
    # - uses_https: actual scheme check values (0 or 1)
    # - IsHTTPS: entirely NaN → filled with 0 (no signal to model)
    # To maintain consistency with the trained model, we keep this pattern:
    # - uses_https: scheme check (provides signal)
    # - IsHTTPS: always 0 (matches the NaN-filled training data)
    # TODO: In Phase 2, regenerate training data with proper IsHTTPS values
    # and retrain the model to use certificate validation as a signal.
    is_https_scheme = scheme == "https"
    
    features = {
        "has_www": hostname.startswith("www."),
        "has_mx_record": domain_info["has_mx_record"],
        "entropy_path": _shannon_entropy(path),
        "HasSocialNet": content_info["has_social_net"],
        "URLSimilarityIndex": _url_similarity_index(domain_info["domain"]),
        "entropy": _shannon_entropy(full_url),  # Full URL entropy (scheme + domain + path + query)
        "uses_https": is_https_scheme,  # Scheme check (provides signal)
        "has_ns_record": domain_info.get("has_ns_record", False),
        "HasCopyrightInfo": content_info["has_copyright_info"],
        "dns_resolves": domain_info["dns_resolves"],
        "hostname_length": len(hostname),
        "entropy_hostname": _shannon_entropy(hostname),
        "HasDescription": content_info["has_description"],
        "url_entropy": _shannon_entropy(path_and_query),  # Path + query only (excludes scheme and domain)
        "creation_year": domain_info["creation_year"] or UNKNOWN_CREATION_YEAR_FALLBACK,
        "has_txt_record": domain_info.get("has_txt_record", False),
        "has_ip": _is_ip_address(hostname),
        "IsHTTPS": 0,  # Always 0 to match original training data (was all NaN → fillna(0))
        "domain_age_days": domain_info["domain_age_days"] or UNKNOWN_DOMAIN_AGE_FALLBACK_DAYS,
        "entropy_url": _shannon_entropy(domain_and_path),  # Domain + path (excludes scheme)
        # Internal flags for adversarial detection (not passed to model)
        "_is_typosquatting": is_typosquatting,
        "_typosquatting_target": matched_legit,
        "_is_subdomain_typosquatting": is_subdomain_typosquatting,
        "_subdomain_typosquatting_target": subdomain_target,
        "_has_malicious_redirect": has_malicious_redirect,
        "_redirect_param_count": redirect_param_count,
        "_has_credential_harvesting": has_credential_harvesting,
        "_has_url_encoding": has_url_encoding,
        "_special_char_count": special_char_count,
        "_has_suspicious_tld": has_suspicious_tld,
        "_has_numeric_subdomain": has_numeric_subdomain,
        "_has_cgi_bin_path": has_cgi_bin_path,
        "_is_url_shortener": is_url_shortener,
        "_has_brand_similarity": has_brand_similarity,
        "_brand_keyword": brand_keyword,
    }

    return features


def build_feature_vector(url: str, feature_order: list[str]) -> tuple[list, dict]:
    """
    Returns (ordered_values, raw_features_dict).
    ordered_values matches feature_order exactly — this is what gets passed
    to model.predict(). raw_features_dict is returned too so the caller can
    log/display the human-readable feature values (e.g. for the AI agent
    explanation or debugging).
    """
    raw = extract_features(url)

    missing = [f for f in feature_order if f not in raw]
    if missing:
        raise ValueError(
            f"Feature extractor is missing features required by the model: {missing}. "
            f"Update extract_features() in services/feature_extractor.py to compute them."
        )

    # Convert booleans to 0/1 for the model, keep numeric values as-is
    ordered_values = [
        int(raw[f]) if isinstance(raw[f], bool) else raw[f]
        for f in feature_order
    ]
    return ordered_values, raw
