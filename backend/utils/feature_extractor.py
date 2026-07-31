import math
import re
from urllib.parse import urlparse

import tldextract


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "bank",
    "account",
    "signin",
    "password",
    "confirm",
]


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0

    probability = [float(text.count(c)) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probability)


def extract_features(url: str) -> dict:
    parsed = urlparse(url)
    extracted = tldextract.extract(url)

    domain = extracted.domain
    subdomain = extracted.subdomain

    features = {
        "url_length": len(url),
        "domain_length": len(domain),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "subdomain_count": len(subdomain.split(".")) if subdomain else 0,
        "dot_count": url.count("."),
        "slash_count": url.count("/"),
        "dash_count": url.count("-"),
        "underscore_count": url.count("_"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "ampersand_count": url.count("&"),
        "at_count": url.count("@"),
        "digit_count": sum(c.isdigit() for c in url),
        "letter_count": sum(c.isalpha() for c in url),
        "special_char_count": len(re.findall(r"[^A-Za-z0-9]", url)),
        "entropy": calculate_entropy(url),
        "https": int(parsed.scheme == "https"),
        "has_ip": int(
            bool(re.search(r"\d{1,3}(?:\.\d{1,3}){3}", parsed.netloc))
        ),
    }

    for keyword in SUSPICIOUS_KEYWORDS:
        features[f"keyword_{keyword}"] = int(keyword in url.lower())

    return features