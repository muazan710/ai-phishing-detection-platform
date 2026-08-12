"""
Page Content Service
------------------------
Fetches a URL's live HTML (free — just `requests`) and extracts the
content-based signals needed by the model: social media links, copyright
notice, meta description. Fails soft everywhere — an unreachable page
should degrade the feature set, not crash the prediction.

Dependencies (add to requirements.txt):
    requests
    beautifulsoup4
"""

from __future__ import annotations

import re

import requests
from bs4 import BeautifulSoup

from services.ssrf_guard import is_url_safe_for_outbound_request

REQUEST_TIMEOUT = 6  # seconds — don't let a slow site stall the whole /predict call
USER_AGENT = "Mozilla/5.0 (compatible; AI-Security-Platform/2.0; +https://example.com/bot)"

SOCIAL_DOMAINS = (
    "facebook.com", "twitter.com", "x.com", "instagram.com",
    "linkedin.com", "youtube.com", "tiktok.com", "pinterest.com",
)


def fetch_page(url: str) -> str | None:
    """Returns raw HTML text, or None if the page couldn't be fetched.
    Performs SSRF guard check before making the outbound request."""
    # SSRF guard: check URL before making outbound request
    if not is_url_safe_for_outbound_request(url):
        return None
    
    try:
        resp = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
            allow_redirects=True,
        )
        if resp.status_code == 200 and "text/html" in resp.headers.get("Content-Type", ""):
            return resp.text
        return None
    except requests.RequestException:
        return None


def get_content_features(url: str) -> dict:
    """
    Returns:
        {
            "page_fetched": bool,
            "has_social_net": bool,
            "has_copyright_info": bool,
            "has_description": bool,
        }
    If the page can't be fetched (timeout, DNS failure, non-HTML response,
    blocked by robots, etc.), all content flags default to False rather
    than raising — this is a soft signal, not a hard requirement.
    """
    html = fetch_page(url)
    if html is None:
        return {
            "page_fetched": False,
            "has_social_net": False,
            "has_copyright_info": False,
            "has_description": False,
        }

    try:
        soup = BeautifulSoup(html, "html.parser")

        # HasSocialNet: any <a href> pointing to a known social platform
        has_social = any(
            any(social in (a.get("href") or "") for social in SOCIAL_DOMAINS)
            for a in soup.find_all("a")
        )

        # HasCopyrightInfo: "copyright" or "©" anywhere in visible text
        text_lower = soup.get_text(" ", strip=True).lower()
        has_copyright = bool(re.search(r"copyright|©|\(c\)\s*\d{4}", text_lower))

        # HasDescription: standard SEO meta description tag present and non-empty
        meta_desc = soup.find("meta", attrs={"name": "description"})
        has_description = bool(meta_desc and meta_desc.get("content", "").strip())

        return {
            "page_fetched": True,
            "has_social_net": has_social,
            "has_copyright_info": has_copyright,
            "has_description": has_description,
        }
    except Exception:
        return {
            "page_fetched": True,
            "has_social_net": False,
            "has_copyright_info": False,
            "has_description": False,
        }
