"""
API Endpoint Tests
----------------------
Tests the /health and /predict endpoints end-to-end, using FastAPI's
TestClient. External services (WHOIS, DNS, VirusTotal, page fetching,
Groq) are mocked so these tests:
  - run in CI without real API keys or network access
  - run fast and deterministically (no flaky live lookups)
  - actually test OUR code's logic, not third-party services' uptime

Run with:
    pytest tests/ -v
"""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

# Make sure `backend/` is importable when running pytest from repo root or backend/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from main import app  # noqa: E402

client = TestClient(app)


# ---------------------------------------------------------------------------
# /health
# ---------------------------------------------------------------------------

def test_health_endpoint_returns_200():
    response = client.get("/health")
    assert response.status_code == 200


def test_health_endpoint_reports_healthy_status():
    response = client.get("/health")
    data = response.json()
    assert data["status"] == "healthy"


# ---------------------------------------------------------------------------
# /predict — mocked external services
# ---------------------------------------------------------------------------

MOCK_DOMAIN_INFO = {
    "domain": "example.com",
    "domain_exists": True,
    "has_mx_record": True,
    "has_ns_record": True,
    "has_txt_record": True,
    "dns_resolves": True,
    "domain_age_days": 3650,
    "creation_year": 2015,
    "creation_date": "2015-01-01T00:00:00",
    "registrar": "Example Registrar Inc.",
    "whois_available": True,
}

MOCK_CONTENT_FEATURES = {
    "page_fetched": True,
    "has_social_net": True,
    "has_copyright_info": True,
    "has_description": True,
}

MOCK_VT_RESULT_CLEAN = {
    "checked": True,
    "malicious_votes": 0,
    "suspicious_votes": 0,
    "harmless_votes": 60,
    "reputation_score": 0.0,
    "error": None,
}

MOCK_VT_RESULT_MALICIOUS = {
    "checked": True,
    "malicious_votes": 20,  # Updated to match new threshold (was 17, now requires 20+)
    "suspicious_votes": 1,
    "harmless_votes": 42,
    "reputation_score": 0.2917,
    "error": None,
}


@pytest.fixture
def mock_external_services_clean():
    """Mocks all external calls to simulate a clean, legitimate URL."""
    with patch("services.feature_extractor.get_domain_intelligence", return_value=MOCK_DOMAIN_INFO), \
         patch("services.feature_extractor.get_content_features", return_value=MOCK_CONTENT_FEATURES), \
         patch("services.prediction_service.get_domain_intelligence", return_value=MOCK_DOMAIN_INFO), \
         patch("services.prediction_service.check_url_reputation", return_value=MOCK_VT_RESULT_CLEAN), \
         patch("services.prediction_service.explain_prediction", return_value="Mocked AI explanation."):
        yield


@pytest.fixture
def mock_external_services_malicious_vt():
    """Mocks external calls to simulate VirusTotal flagging the URL as malicious,
    to test the risk-escalation override in prediction_service.py."""
    with patch("services.feature_extractor.get_domain_intelligence", return_value=MOCK_DOMAIN_INFO), \
         patch("services.feature_extractor.get_content_features", return_value=MOCK_CONTENT_FEATURES), \
         patch("services.prediction_service.get_domain_intelligence", return_value=MOCK_DOMAIN_INFO), \
         patch("services.prediction_service.check_url_reputation", return_value=MOCK_VT_RESULT_MALICIOUS), \
         patch("services.prediction_service.explain_prediction", return_value="Mocked AI explanation."):
        yield


@pytest.fixture
def mock_external_services_nonexistent_domain():
    """Mocks external calls to simulate a domain that doesn't exist at all."""
    nonexistent = {**MOCK_DOMAIN_INFO, "domain_exists": False, "dns_resolves": False,
                    "whois_available": False, "domain_age_days": None, "creation_year": None,
                    "creation_date": None, "registrar": None,
                    "has_mx_record": False, "has_ns_record": False, "has_txt_record": False}
    with patch("services.feature_extractor.get_domain_intelligence", return_value=nonexistent), \
         patch("services.feature_extractor.get_content_features", return_value={
             "page_fetched": False, "has_social_net": False,
             "has_copyright_info": False, "has_description": False}), \
         patch("services.prediction_service.get_domain_intelligence", return_value=nonexistent), \
         patch("services.prediction_service.check_url_reputation", return_value={
             "checked": False, "malicious_votes": 0, "suspicious_votes": 0,
             "harmless_votes": 0, "reputation_score": 0.0, "error": "not previously seen"}), \
         patch("services.prediction_service.explain_prediction", return_value="Mocked AI explanation."):
        yield


def test_predict_returns_200_for_valid_url(mock_external_services_clean):
    response = client.post("/predict/", json={"url": "https://example.com"})
    assert response.status_code == 200


def test_predict_response_has_expected_schema(mock_external_services_clean):
    response = client.post("/predict/", json={"url": "https://example.com"})
    data = response.json()

    for field in ("prediction", "confidence", "risk_level", "shap_explanation",
                   "domain_intelligence", "virus_total", "ai_explanation", "raw_features"):
        assert field in data, f"Missing expected field: {field}"

    assert 0.0 <= data["confidence"] <= 1.0
    assert data["risk_level"] in ("safe", "low_risk", "suspicious", "high_risk")
    assert isinstance(data["shap_explanation"], list)
    assert len(data["raw_features"]) == 22  # Updated to include typosquatting features


def test_predict_rejects_missing_url():
    response = client.post("/predict/", json={})
    assert response.status_code == 422  # FastAPI/Pydantic validation error


def test_virustotal_override_escalates_risk_level(mock_external_services_malicious_vt):
    """Regression test for the bug where VirusTotal flagged a URL as malicious
    (20+ vendors) but the dashboard still showed 'SAFE' because the ML model's
    own confidence was used in isolation. This must not regress."""
    response = client.post("/predict/", json={"url": "https://suspicious-test-domain.example"})
    data = response.json()

    assert data["risk_level"] in ("suspicious", "high_risk"), (
        "VirusTotal flagged 20+ vendors as malicious, but risk_level was not escalated. "
        "Check the override logic in services/prediction_service.py."
    )
    assert data["risk_override_reason"] is not None
    assert "VirusTotal" in data["risk_override_reason"]


def test_nonexistent_domain_is_not_silently_marked_safe(mock_external_services_nonexistent_domain):
    """Regression test: a domain with no DNS resolution and no WHOIS record
    should never be shown as 'safe' — see domain_exists override."""
    response = client.post("/predict/", json={"url": "http://this-domain-should-not-exist-xyz123.com"})
    data = response.json()

    assert data["domain_intelligence"]["domain_exists"] is False
    assert data["risk_level"] != "safe", (
        "A nonexistent domain should never be reported as safe. "
        "Check the domain_exists override logic in services/prediction_service.py."
    )


# ---------------------------------------------------------------------------
# SSRF Prevention Tests
# ---------------------------------------------------------------------------

def test_predict_rejects_loopback_ip():
    """SSRF test: URLs with loopback IP addresses (127.0.0.0/8) should be rejected."""
    response = client.post("/predict/", json={"url": "http://127.0.0.1/admin"})
    assert response.status_code == 422  # Pydantic validation error


def test_predict_rejects_cloud_metadata_endpoint():
    """SSRF test: URLs with cloud metadata endpoint (169.254.169.254) should be rejected."""
    response = client.post("/predict/", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert response.status_code == 422  # Pydantic validation error


def test_predict_rejects_private_ip():
    """SSRF test: URLs with private IP addresses (192.168.0.0/16) should be rejected."""
    response = client.post("/predict/", json={"url": "http://192.168.1.1/admin"})
    assert response.status_code == 422  # Pydantic validation error


def test_predict_rejects_link_local_ip():
    """SSRF test: URLs with link-local IP addresses (169.254.0.0/16) should be rejected."""
    response = client.post("/predict/", json={"url": "http://169.254.1.1/test"})
    assert response.status_code == 422  # Pydantic validation error


def test_predict_rejects_invalid_scheme():
    """SSRF test: URLs with non-http/https schemes should be rejected."""
    response = client.post("/predict/", json={"url": "file:///etc/passwd"})
    assert response.status_code == 422  # Pydantic validation error


def test_predict_rejects_excessive_url_length():
    """SSRF test: URLs exceeding 2048 characters should be rejected."""
    long_url = "https://example.com/" + "a" * 2048
    response = client.post("/predict/", json={"url": long_url})
    assert response.status_code == 422  # Pydantic validation error


def test_predict_accepts_normal_public_url(mock_external_services_clean):
    """SSRF test: Normal public URLs should pass validation and be processed."""
    response = client.post("/predict/", json={"url": "https://example.com"})
    assert response.status_code == 200  # Should succeed
