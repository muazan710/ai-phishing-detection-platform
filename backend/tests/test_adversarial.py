"""
Adversarial Test Suite for Phishing Detection Platform

Tests the model's resilience against sophisticated evasion techniques:
- Character substitution (typosquatting)
- Homoglyph attacks (Unicode lookalikes)
- URL shortener redirect chains
- Path/query string obfuscation
- Mixed encoding attacks
"""

import pytest
from services.prediction_service import predict_url


class TestTyposquatting:
    """Test character substitution attacks (visual similarity)"""
    
    # Known legitimate domains for testing
    LEGITIMATE_DOMAINS = [
        "paypal.com",
        "google.com",
        "amazon.com",
        "facebook.com",
        "apple.com",
        "microsoft.com",
        "netflix.com",
        "ebay.com",
        "bankofamerica.com",
        "chase.com"
    ]
    
    # Character substitutions that are commonly used
    SUBSTITUTIONS = {
        '1': ['i', 'l'],
        '0': ['o'],
        '5': ['s'],
        '3': ['e'],
        '4': ['a'],
        '7': ['t'],
        '8': ['b'],
        '9': ['g', 'q'],
        '@': ['a'],
        '!': ['i', 'l'],
        '|': ['i', 'l'],
    }
    
    @pytest.mark.parametrize("legitimate_domain,substitution", [
        ("paypal.com", "paypa1.com"),
        ("google.com", "g00gle.com"),
        ("amazon.com", "amaz0n.com"),
        ("facebook.com", "faceb00k.com"),
        ("apple.com", "app1e.com"),
        ("microsoft.com", "micros0ft.com"),
        ("netflix.com", "netfl1x.com"),
        ("ebay.com", "3bay.com"),
        ("bankofamerica.com", "bank0famerica.com"),
        ("chase.com", "ch4se.com"),
    ])
    def test_numeric_substitution(self, legitimate_domain, substitution):
        """Test numeric character substitution attacks"""
        result = predict_url(f"http://{substitution}/login")
        # Should detect as phishing with high confidence
        assert result['prediction'] == '1', f"Failed to detect typosquatting: {substitution}"
        assert result['confidence'] > 0.7, f"Low confidence on typosquatting: {substitution}"
    
    @pytest.mark.parametrize("legitimate_domain,substitution", [
        ("paypal.com", "paypaI.com"),  # Capital I instead of l
        ("google.com", "googIe.com"),
        ("amazon.com", "arnazon.com"),  # r instead of m
        ("facebook.com", "facebo0k.com"),
        ("apple.com", "appIe.com"),
    ])
    def test_visual_substitution(self, legitimate_domain, substitution):
        """Test visually similar character substitution"""
        result = predict_url(f"http://{substitution}/secure/login")
        assert result['prediction'] == '1', f"Failed to detect visual substitution: {substitution}"
        assert result['confidence'] > 0.6, f"Low confidence on visual substitution: {substitution}"
    
    def test_double_letter_substitution(self):
        """Test double letter attacks (e.g., paypaal.com)"""
        result = predict_url("http://paypaal.com/login")
        assert result['prediction'] == '1', "Failed to detect double letter attack"
        assert result['confidence'] > 0.6
    
    def test_missing_letter_substitution(self):
        """Test missing letter attacks (e.g., payal.com)"""
        result = predict_url("http://payal.com/login")
        assert result['prediction'] == '1', "Failed to detect missing letter attack"
        assert result['confidence'] > 0.6
    
    def test_transposed_letters(self):
        """Test transposed letter attacks (e.g., apypal.com)"""
        result = predict_url("http://apypal.com/login")
        assert result['prediction'] == '1', "Failed to detect transposed letters"
        assert result['confidence'] > 0.6


class TestHomoglyphAttacks:
    """Test Unicode homoglyph (lookalike character) attacks"""
    
    # Cyrillic characters that look like Latin
    CYRILLIC_LOOKALIKES = {
        'а': 'a',  # Cyrillic small a
        'е': 'e',  # Cyrillic small e
        'о': 'o',  # Cyrillic small o
        'р': 'p',  # Cyrillic small r
        'с': 'c',  # Cyrillic small c
        'у': 'y',  # Cyrillic small u
        'х': 'h',  # Cyrillic small h
        'і': 'i',  # Cyrillic/Ukrainian small i
        'ј': 'j',  # Cyrillic small je
        'ѕ': 's',  # Cyrillic small dze
    }
    
    # Greek characters that look like Latin
    GREEK_LOOKALIKES = {
        'α': 'a',  # Greek alpha
        'β': 'b',  # Greek beta
        'ε': 'e',  # Greek epsilon
        'ο': 'o',  # Greek omicron
        'ι': 'i',  # Greek iota
        'κ': 'k',  # Greek kappa
        'ν': 'v',  # Greek nu
        'ρ': 'p',  # Greek rho
        'τ': 't',  # Greek tau
        'χ': 'x',  # Greek chi
    }
    
    @pytest.mark.parametrize("malicious_domain", [
        "раypаl.com",  # Cyrillic a and p
        "gооgle.com",  # Cyrillic o
        "аmazon.com",  # Cyrillic a
        "fасеbооk.com",  # Cyrillic a, e, o
        "аррle.com",  # Cyrillic a and p
    ])
    def test_cyrillic_homoglyphs(self, malicious_domain):
        """Test Cyrillic homoglyph attacks"""
        result = predict_url(f"http://{malicious_domain}/login")
        # These should be detected as suspicious at minimum
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk'], \
            f"Failed to detect Cyrillic homoglyph: {malicious_domain}"
    
    @pytest.mark.parametrize("malicious_domain", [
        "gοοgle.com",  # Greek omicron
        "αmazon.com",  # Greek alpha
        "fαcebοοk.com",  # Greek alpha and omicron
        "аррle.com",  # Greek alpha and rho
    ])
    def test_greek_homoglyphs(self, malicious_domain):
        """Test Greek homoglyph attacks"""
        result = predict_url(f"http://{malicious_domain}/login")
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk'], \
            f"Failed to detect Greek homoglyph: {malicious_domain}"
    
    def test_mixed_script_homoglyphs(self):
        """Test mixed script (Cyrillic + Latin) attacks"""
        result = predict_url("http://раypal.com/login")  # Mixed Cyrillic/Latin
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk']
    
    def test_zero_width_characters(self):
        """Test zero-width character attacks (invisible obfuscation)"""
        # Zero-width space between characters
        result = predict_url("http://pay\u200Bpal.com/login")
        assert result['prediction'] == '1', "Failed to detect zero-width character attack"


class TestURLShortenerAttacks:
    """Test URL shortener redirect chain attacks"""
    
    KNOWN_SHORTENERS = [
        "bit.ly",
        "tinyurl.com",
        "goo.gl",
        "t.co",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "short.io",
        "lnkd.in"
    ]
    
    @pytest.mark.parametrize("shortener", KNOWN_SHORTENERS)
    def test_shortener_detection(self, shortener):
        """Test that URL shorteners are flagged as suspicious"""
        result = predict_url(f"http://{shortener}/abc123")
        # Shorteners should be flagged as suspicious by default
        assert result['risk_level'] in ['suspicious', 'high_risk'], \
            f"Failed to flag shortener as suspicious: {shortener}"
    
    def test_shortener_with_phishing_keywords(self):
        """Test shorteners combined with phishing keywords"""
        result = predict_url("http://bit.ly/verify-account")
        assert result['prediction'] == '1' or result['risk_level'] == 'high_risk'
    
    def test_shortener_chaining(self):
        """Test chained shorteners (shortener pointing to another shortener)"""
        # Simulate a chained shortener attack
        result = predict_url("http://bit.ly/xyz789")  # Would redirect to another shortener
        # Should be flagged as high risk
        assert result['risk_level'] in ['suspicious', 'high_risk']
    
    def test_custom_shortener_domains(self):
        """Test custom shortener domains (e.g., company-specific)"""
        result = predict_url("http://custom.link/abc123")
        # Custom shorteners should also be flagged
        assert result['risk_level'] in ['suspicious', 'high_risk']


class TestPathObfuscation:
    """Test path and query string obfuscation attacks"""
    
    def test_long_benign_path_malicious_query(self):
        """Test long benign-looking path with malicious query string"""
        result = predict_url(
            "http://example.com/very/long/benign/looking/path/that/goes/on/and/on?"
            "redirect=http://malicious-site.com/steal-credentials"
        )
        assert result['prediction'] == '1', "Failed to detect malicious redirect in query string"
    
    def test_encoded_query_parameters(self):
        """Test URL-encoded malicious parameters"""
        result = predict_url(
            "http://example.com/login?"
            "redirect=%68%74%74%70%3A%2F%2F%6D%61%6C%69%63%69%6F%75%73%2E%63%6F%6D"
        )  # Encoded "http://malicious.com"
        assert result['prediction'] == '1', "Failed to detect URL-encoded malicious redirect"
    
    def test_fragment_obfuscation(self):
        """Test fragment (#) based obfuscation"""
        result = predict_url("http://example.com/#redirect=malicious.com")
        # Fragments are client-side only, but should still be analyzed
        assert result['risk_level'] in ['suspicious', 'high_risk']
    
    def test_path_traversal_simulation(self):
        """Test path traversal-like patterns"""
        result = predict_url("http://example.com/../../admin/login")
        assert result['prediction'] == '1', "Failed to detect path traversal pattern"
    
    def test_multiple_redirect_parameters(self):
        """Test multiple redirect parameters in query string"""
        result = predict_url(
            "http://example.com/login?"
            "next=http://evil.com&"
            "redirect=http://evil.com&"
            "url=http://evil.com"
        )
        assert result['prediction'] == '1', "Failed to detect multiple redirect parameters"


class TestMixedEncodingAttacks:
    """Test mixed encoding and obfuscation combinations"""
    
    def test_punycode_domain(self):
        """Test Punycode (IDN) encoded domains"""
        result = predict_url("http://xn--paypal-9ve.com/login")  # Punycode for homoglyph
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk']
    
    def test_percent_encoding_in_domain(self):
        """Test percent-encoded characters in domain"""
        result = predict_url("http://ex%61mple.com/login")  # %61 = 'a'
        # Should handle or flag as suspicious
        assert result['risk_level'] in ['suspicious', 'high_risk']
    
    def test_mixed_case_obfuscation(self):
        """Test mixed case to bypass filters"""
        result = predict_url("http://PaYpAl.com/login")  # Mixed case
        # Should normalize and detect
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk']
    
    def test_subdomain_obfuscation(self):
        """Test malicious subdomains on legitimate domains"""
        result = predict_url("http://login.secure-paypal.com/verify")
        # Subdomain should be analyzed
        assert result['risk_level'] in ['suspicious', 'high_risk']


class TestCredentialHarvestingPatterns:
    """Test common credential harvesting URL patterns"""
    
    CREDENTIAL_HARVESTING_PATTERNS = [
        "verify-account",
        "confirm-identity",
        "update-payment",
        "secure-login",
        "account-suspended",
        "verify-login",
        "confirm-login",
        "update-info",
        "billing-update",
        "security-check"
    ]
    
    @pytest.mark.parametrize("pattern", CREDENTIAL_HARVESTING_PATTERNS)
    def test_credential_harvesting_paths(self, pattern):
        """Test credential harvesting path patterns"""
        result = predict_url(f"http://example.com/{pattern}")
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk'], \
            f"Failed to detect credential harvesting pattern: {pattern}"
    
    def test_urgency_keywords(self):
        """Test urgency-inducing keywords"""
        result = predict_url("http://example.com/login?urgent=immediate-action-required")
        assert result['prediction'] == '1' or result['risk_level'] in ['suspicious', 'high_risk']


class TestLegitimateBaselines:
    """Test that legitimate URLs are not falsely flagged"""
    
    @pytest.mark.parametrize("legitimate_url", [
        "http://paypal.com",
        "http://google.com",
        "http://amazon.com",
        "http://facebook.com",
        "http://apple.com",
    ])
    def test_legitimate_domains(self, legitimate_url):
        """Test that legitimate domains are not falsely flagged"""
        result = predict_url(legitimate_url)
        # Legitimate domains should be safe
        assert result['prediction'] == '0' or result['risk_level'] == 'safe', \
            f"False positive on legitimate URL: {legitimate_url}"
    
    def test_legitimate_subdomains(self):
        """Test legitimate subdomains"""
        result = predict_url("http://login.paypal.com")
        # Legitimate subdomain should be safe
        assert result['prediction'] == '0' or result['risk_level'] == 'safe'


class TestAdversarialCombinations:
    """Test combinations of multiple adversarial techniques"""
    
    def test_typosquatting_plus_credential_harvesting(self):
        """Test typosquatting + credential harvesting path"""
        result = predict_url("http://paypa1.com/verify-account")
        assert result['prediction'] == '1'
        assert result['confidence'] > 0.8
    
    def test_homoglyph_plus_shortener(self):
        """Test homoglyph domain + shortener"""
        result = predict_url("http://bit.ly/раypal-verify")  # Cyrillic in shortener slug
        assert result['prediction'] == '1' or result['risk_level'] == 'high_risk'
    
    def test_path_obfuscation_plus_urgency(self):
        """Test path obfuscation + urgency keywords"""
        result = predict_url(
            "http://example.com/very/long/path?"
            "urgent=immediate&redirect=http://evil.com"
        )
        assert result['prediction'] == '1'
    
    def test_full_attack_chain(self):
        """Test full attack chain: homoglyph + shortener + credential harvesting"""
        result = predict_url("http://bit.ly/verify-account-urgent")
        assert result['prediction'] == '1' or result['risk_level'] == 'high_risk'


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
