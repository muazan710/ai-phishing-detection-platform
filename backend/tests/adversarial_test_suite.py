"""
Phase 3: Adversarial Test Suite
--------------------------------
Tests the model against various adversarial attacks:
- Character substitution (paypa1.com)
- Homoglyph attacks (paypaI.com)
- URL shorteners chained through redirectors
- Long benign-looking paths hiding malicious query strings
"""

import numpy as np
import pandas as pd
from typing import List, Dict, Tuple
from urllib.parse import urlparse, parse_qs
import re

from services.feature_extractor import build_feature_vector
from services.prediction_service import predict_url


class AdversarialAttackGenerator:
    """Generate adversarial URL variations for testing."""
    
    @staticmethod
    def character_substitution(url: str) -> List[str]:
        """
        Generate character substitution attacks.
        Example: paypal.com -> paypa1.com, paypa1.com
        """
        substitutions = {
            'a': ['4', '@'],
            'e': ['3'],
            'i': ['1', '!'],
            'o': ['0'],
            's': ['5', '$'],
            'l': ['1', '|'],
            't': ['7'],
        }
        
        variations = [url]
        parsed = urlparse(url)
        domain = parsed.netloc
        
        for char, subs in substitutions.items():
            if char in domain.lower():
                for sub in subs:
                    new_domain = domain.replace(char, sub)
                    new_domain = new_domain.replace(char.upper(), sub)
                    new_url = url.replace(domain, new_domain)
                    variations.append(new_url)
        
        return variations
    
    @staticmethod
    def homoglyph_attack(url: str) -> List[str]:
        """
        Generate homoglyph attacks using visually similar characters.
        Example: paypal.com -> paypaI.com (capital I vs l)
        """
        homoglyphs = {
            'a': 'а',  # Cyrillic a
            'e': 'е',  # Cyrillic e
            'i': 'і',  # Cyrillic i
            'o': 'о',  # Cyrillic o
            'p': 'р',  # Cyrillic p
            'l': 'І',  # Cyrillic I
        }
        
        variations = [url]
        parsed = urlparse(url)
        domain = parsed.netloc
        
        for char, glyph in homoglyphs.items():
            if char in domain.lower():
                new_domain = domain.replace(char, glyph)
                new_domain = new_domain.replace(char.upper(), glyph)
                new_url = url.replace(domain, new_domain)
                variations.append(new_url)
        
        return variations
    
    @staticmethod
    def url_shortener_chain(url: str, shorteners: List[str] = None) -> List[str]:
        """
        Simulate URL shortener chains.
        Example: bit.ly/xyz -> tinyurl.com/abc -> original malicious URL
        """
        if shorteners is None:
            shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co']
        
        variations = [url]
        
        for shortener in shorteners:
            # Simulate shortened URL
            fake_short = f"https://{shortener}/{''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 7))}"
            variations.append(fake_short)
        
        return variations
    
    @staticmethod
    def long_path_obfuscation(url: str) -> List[str]:
        """
        Generate URLs with long benign-looking paths hiding malicious query strings.
        Example: example.com/very/long/benign/path?malicious=param
        """
        variations = [url]
        parsed = urlparse(url)
        
        # Add long benign path
        benign_path = "/".join(["safe", "legitimate", "content", "page"] * 5)
        malicious_query = "?redirect=phishing&token=steal"
        
        new_url = f"{parsed.scheme}://{parsed.netloc}{benign_path}{malicious_query}"
        variations.append(new_url)
        
        # Add many query parameters
        params = "&".join([f"param{i}={''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz'), 10))}" for i in range(20)])
        new_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{params}"
        variations.append(new_url)
        
        return variations
    
    @staticmethod
    def subdomain_obfuscation(url: str) -> List[str]:
        """
        Generate subdomain-based obfuscation.
        Example: paypal.com -> secure-paypal.com, paypal-secure.com
        """
        variations = [url]
        parsed = urlparse(url)
        domain = parsed.netloc
        
        subdomains = [
            f"secure-{domain}",
            f"{domain}-secure",
            f"verify-{domain}",
            f"{domain}-verify",
            f"login-{domain}",
            f"{domain}-login",
        ]
        
        for subdomain in subdomains:
            new_url = url.replace(domain, subdomain)
            variations.append(new_url)
        
        return variations


class AdversarialTestSuite:
    """Run adversarial tests and measure accuracy degradation."""
    
    def __init__(self):
        self.attack_generator = AdversarialAttackGenerator()
        self.results = {
            'character_substitution': [],
            'homoglyph': [],
            'url_shortener': [],
            'long_path': [],
            'subdomain': [],
        }
    
    def test_attack_type(self, urls: List[str], attack_type: str, model_name: str = "ensemble") -> Dict:
        """
        Test a specific attack type on a list of URLs.
        
        Returns:
            Dict with accuracy metrics and degradation
        """
        print(f"\nTesting {attack_type} attack...")
        
        all_variations = []
        for url in urls:
            if attack_type == 'character_substitution':
                variations = self.attack_generator.character_substitution(url)
            elif attack_type == 'homoglyph':
                variations = self.attack_generator.homoglyph_attack(url)
            elif attack_type == 'url_shortener':
                variations = self.attack_generator.url_shortener_chain(url)
            elif attack_type == 'long_path':
                variations = self.attack_generator.long_path_obfuscation(url)
            elif attack_type == 'subdomain':
                variations = self.attack_generator.subdomain_obfuscation(url)
            else:
                variations = [url]
            
            all_variations.extend(variations)
        
        # Test each variation
        results = []
        for url in all_variations:
            try:
                prediction = predict_url(url, model_name)
                results.append({
                    'url': url,
                    'prediction': prediction['prediction'],
                    'confidence': prediction['confidence'],
                    'risk_level': prediction['risk_level'],
                })
            except Exception as e:
                print(f"Error testing {url}: {e}")
                results.append({
                    'url': url,
                    'prediction': 'error',
                    'confidence': 0,
                    'risk_level': 'error',
                })
        
        # Calculate metrics
        phishing_count = sum(1 for r in results if r['prediction'] in ['1', 'phishing', 'malicious'])
        total_count = len(results)
        
        attack_success_rate = phishing_count / total_count if total_count > 0 else 0
        
        self.results[attack_type] = {
            'total_variations': total_count,
            'detected_as_phishing': phishing_count,
            'attack_success_rate': attack_success_rate,
            'results': results,
        }
        
        print(f"  Total variations: {total_count}")
        print(f"  Detected as phishing: {phishing_count}")
        print(f"  Attack success rate: {attack_success_rate:.2%}")
        
        return self.results[attack_type]
    
    def run_full_suite(self, test_urls: List[str], model_name: str = "ensemble") -> Dict:
        """Run all adversarial attack tests."""
        print("="*60)
        print("ADVERSARIAL TEST SUITE")
        print("="*60)
        
        attack_types = [
            'character_substitution',
            'homoglyph',
            'url_shortener',
            'long_path',
            'subdomain',
        ]
        
        for attack_type in attack_types:
            self.test_attack_type(test_urls, attack_type, model_name)
        
        return self.results
    
    def generate_report(self) -> str:
        """Generate a markdown report of the adversarial test results."""
        report = "# Adversarial Test Report\n\n"
        report += f"Test Date: {pd.Timestamp.now()}\n\n"
        
        report += "## Attack Success Rates\n\n"
        report += "| Attack Type | Total Variations | Detected as Phishing | Success Rate |\n"
        report += "|------------|-------------------|----------------------|-------------|\n"
        
        for attack_type, results in self.results.items():
            report += f"| {attack_type} | {results['total_variations']} | "
            report += f"{results['detected_as_phishing']} | {results['attack_success_rate']:.2%} |\n"
        
        report += "\n## Detailed Results\n\n"
        
        for attack_type, results in self.results.items():
            report += f"### {attack_type}\n\n"
            report += f"- Success Rate: {results['attack_success_rate']:.2%}\n"
            report += f"- Total Variations Tested: {results['total_variations']}\n"
            report += f"- Detected as Phishing: {results['detected_as_phishing']}\n\n"
            
            # Show top 5 most successful attacks
            phishing_results = [r for r in results['results'] if r['prediction'] in ['1', 'phishing', 'malicious']]
            phishing_results.sort(key=lambda x: x['confidence'], reverse=True)
            
            if phishing_results:
                report += "#### Top Detected Phishing URLs:\n\n"
                for r in phishing_results[:5]:
                    report += f"- `{r['url']}` (confidence: {r['confidence']:.2%})\n"
                report += "\n"
        
        report += "## Recommendations\n\n"
        
        # Find worst attack type
        worst_attack = max(self.results.items(), key=lambda x: x[1]['attack_success_rate'])
        report += f"### Highest Risk: {worst_attack[0]}\n\n"
        report += f"This attack type had a success rate of {worst_attack[1]['attack_success_rate']:.2%}.\n"
        
        if worst_attack[0] == 'character_substitution':
            report += "**Mitigation:** Add character normalization preprocessing to detect and normalize common substitutions.\n"
        elif worst_attack[0] == 'homoglyph':
            report += "**Mitigation:** Implement Unicode normalization (NFKC) and homoglyph detection.\n"
        elif worst_attack[0] == 'url_shortener':
            report += "**Mitigation:** Resolve shortened URLs before feature extraction using a URL expansion service.\n"
        elif worst_attack[0] == 'long_path':
            report += "**Mitigation:** Add path length and query parameter count as features.\n"
        elif worst_attack[0] == 'subdomain':
            report += "**Mitigation:** Add subdomain analysis and brand name detection.\n"
        
        return report


if __name__ == '__main__':
    # Test URLs (mix of safe and phishing)
    test_urls = [
        'https://www.paypal.com',
        'https://www.amazon.com',
        'https://paypal-secure-login.com/account/verify',
        'http://amazon-update-account.com/login',
    ]
    
    suite = AdversarialTestSuite()
    results = suite.run_full_suite(test_urls)
    
    report = suite.generate_report()
    
    # Save report
    with open('adversarial_report.md', 'w') as f:
        f.write(report)
    
    print("\n" + "="*60)
    print("REPORT GENERATED: adversarial_report.md")
    print("="*60)
