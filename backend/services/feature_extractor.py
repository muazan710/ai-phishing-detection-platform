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

    domain_info = get_domain_intelligence(url)
    content_info = get_content_features(url)

    # Detect typosquatting (for rule-based override, not model feature)
    is_typosquatting, matched_legit = _detect_typosquatting(domain_info["domain"])

    # Distinct entropy calculations for different URL components
    full_url = url if "://" in url else f"http://{url}"
    domain_and_path = f"{hostname}{path}"
    path_and_query = f"{path}{parsed.query}"
    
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
        "_is_typosquatting": is_typosquatting,  # Internal flag for rule-based override (not passed to model)
        "_typosquatting_target": matched_legit,  # Internal flag for rule-based override (not passed to model)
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
