"""
VirusTotal Reputation Check Service
--------------------------------------
Uses VirusTotal's free public API (v3). Free tier: 500 requests/day,
4 requests/minute. Sign up free at https://www.virustotal.com/gui/join-us
to get an API key — no credit card required.

Dependencies (add to requirements.txt):
    requests

Set in your .env:
    VIRUSTOTAL_API_KEY=your_free_key_here
"""

from __future__ import annotations

import base64
import os
import time

import requests

VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# Simple in-memory rate limiter for the free tier (4 req/min)
_last_request_time = 0.0
_MIN_SECONDS_BETWEEN_REQUESTS = 15  # 4/min = 1 every 15s


def _url_to_id(url: str) -> str:
    """VirusTotal identifies URLs by URL-safe base64 of the URL, no padding."""
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def check_url_reputation(url: str) -> dict:
    """
    Returns:
        {
            "checked": bool,
            "malicious_votes": int,
            "suspicious_votes": int,
            "harmless_votes": int,
            "reputation_score": float,   # 0.0 (clean) to 1.0 (malicious)
            "error": str | None
        }
    Fails soft: if no API key is set, rate limit is hit, or VT has never
    seen the URL, returns checked=False rather than raising — the caller
    should treat this as "no external signal available", not an error.
    """
    global _last_request_time

    if not VT_API_KEY:
        return _empty_result(error="No VIRUSTOTAL_API_KEY set — skipping external check.")

    # Respect free-tier rate limit
    elapsed = time.time() - _last_request_time
    if elapsed < _MIN_SECONDS_BETWEEN_REQUESTS:
        return _empty_result(error="Rate limit guard: skipped to stay within VT free tier.")

    try:
        url_id = _url_to_id(url)
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(f"{VT_BASE_URL}/urls/{url_id}", headers=headers, timeout=8)
        _last_request_time = time.time()

        if resp.status_code == 404:
            # VT has never scanned this URL before — submit it for future checks,
            # but don't block this request waiting for a scan to finish.
            requests.post(
                f"{VT_BASE_URL}/urls",
                headers=headers,
                data={"url": url},
                timeout=8,
            )
            return _empty_result(error="URL not previously seen by VirusTotal; submitted for scanning.")

        if resp.status_code != 200:
            return _empty_result(error=f"VirusTotal API returned status {resp.status_code}")

        data = resp.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        total = malicious + suspicious + harmless + stats.get("undetected", 0)

        reputation_score = (malicious + 0.5 * suspicious) / total if total > 0 else 0.0

        return {
            "checked": True,
            "malicious_votes": malicious,
            "suspicious_votes": suspicious,
            "harmless_votes": harmless,
            "reputation_score": round(reputation_score, 4),
            "error": None,
        }

    except requests.RequestException as e:
        return _empty_result(error=f"VirusTotal request failed: {e}")


def _empty_result(error: str) -> dict:
    return {
        "checked": False,
        "malicious_votes": 0,
        "suspicious_votes": 0,
        "harmless_votes": 0,
        "reputation_score": 0.0,
        "error": error,
    }
