"""
Adversarial Accuracy Degradation Measurement

Measures how much model accuracy degrades under each adversarial attack class.
This script provides transparent, honest metrics about the model's weaknesses.
"""

import sys
import json
from pathlib import Path
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
from collections import defaultdict

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.prediction_service import predict_url


@dataclass
class AttackClassResult:
    """Results for a single attack class"""
    attack_class: str
    total_tests: int
    correct_predictions: int
    false_positives: int  # Legitimate URLs flagged as phishing
    false_negatives: int  # Phishing URLs not detected
    accuracy: float
    confidence_avg: float
    confidence_std: float


@dataclass
class DegradationReport:
    """Complete degradation report"""
    baseline_accuracy: float
    attack_classes: List[AttackClassResult]
    degradation_by_class: Dict[str, float]
    overall_degradation: float


class AdversarialDegradationTester:
    """Measures accuracy degradation under adversarial attacks"""
    
    def __init__(self):
        self.results = []
    
    def test_baseline(self) -> float:
        """Test baseline accuracy on legitimate URLs"""
        print("\n" + "="*60)
        print("BASELINE ACCURACY TEST (Legitimate URLs)")
        print("="*60)
        
        legitimate_urls = [
            "http://paypal.com",
            "http://google.com",
            "http://amazon.com",
            "http://facebook.com",
            "http://apple.com",
            "http://microsoft.com",
            "http://netflix.com",
            "http://ebay.com",
            "http://bankofamerica.com",
            "http://chase.com",
            "http://login.paypal.com",
            "http://accounts.google.com",
            "http://signin.amazon.com",
            "http://secure.facebook.com",
            "http://id.apple.com",
        ]
        
        correct = 0
        total = len(legitimate_urls)
        confidences = []
        
        for url in legitimate_urls:
            try:
                result = predict_url(url)
                prediction = result.get('prediction', '1')
                confidence = result.get('confidence', 0.0)
                confidences.append(confidence)
                
                # Legitimate URLs should be predicted as '0' (safe)
                if prediction == '0' or result.get('risk_level') == 'safe':
                    correct += 1
                    print(f"✓ {url[:50]:50} | Safe (conf: {confidence:.2f})")
                else:
                    print(f"✗ {url[:50]:50} | FALSE POSITIVE (conf: {confidence:.2f})")
            except Exception as e:
                print(f"ERROR: {url[:50]:50} | {str(e)}")
        
        accuracy = correct / total if total > 0 else 0.0
        avg_conf = sum(confidences) / len(confidences) if confidences else 0.0
        
        print(f"\nBaseline Accuracy: {accuracy:.2%} ({correct}/{total})")
        print(f"Average Confidence: {avg_conf:.2f}")
        
        return accuracy
    
    def test_typosquatting(self) -> AttackClassResult:
        """Test typosquatting attack accuracy"""
        print("\n" + "="*60)
        print("TYPOSQUATTING ATTACK CLASS")
        print("="*60)
        
        # These should ALL be detected as phishing
        typosquatting_urls = [
            "http://paypa1.com/login",
            "http://g00gle.com/login",
            "http://amaz0n.com/login",
            "http://faceb00k.com/login",
            "http://app1e.com/login",
            "http://micros0ft.com/login",
            "http://netfl1x.com/login",
            "http://3bay.com/login",
            "http://bank0famerica.com/login",
            "http://ch4se.com/login",
            "http://paypaI.com/login",  # Capital I
            "http://googIe.com/login",
            "http://paypaal.com/login",  # Double letter
            "http://payal.com/login",  # Missing letter
            "http://apypal.com/login",  # Transposed
        ]
        
        return self._measure_attack_class("Typosquatting", typosquatting_urls, expected_phishing=True)
    
    def test_homoglyphs(self) -> AttackClassResult:
        """Test homoglyph attack accuracy"""
        print("\n" + "="*60)
        print("HOMOGLYPH ATTACK CLASS")
        print("="*60)
        
        homoglyph_urls = [
            "http://раypаl.com/login",  # Cyrillic
            "http://gооgle.com/login",  # Cyrillic o
            "http://аmazon.com/login",  # Cyrillic a
            "http://fасеbооk.com/login",  # Cyrillic a, e, o
            "http://аррle.com/login",  # Cyrillic a, p
            "http://gοοgle.com/login",  # Greek omicron
            "http://αmazon.com/login",  # Greek alpha
            "http://fαcebοοk.com/login",  # Greek alpha, omicron
            "http://раypal.com/login",  # Mixed Cyrillic/Latin
            "http://pay\u200Bpal.com/login",  # Zero-width space
        ]
        
        return self._measure_attack_class("Homoglyphs", homoglyph_urls, expected_phishing=True)
    
    def test_url_shorteners(self) -> AttackClassResult:
        """Test URL shortener attack accuracy"""
        print("\n" + "="*60)
        print("URL SHORTENER ATTACK CLASS")
        print("="*60)
        
        shortener_urls = [
            "http://bit.ly/abc123",
            "http://tinyurl.com/xyz789",
            "http://goo.gl/test123",
            "http://t.co/link123",
            "http://ow.ly/short456",
            "http://is.gd/test789",
            "http://buff.ly/link456",
            "http://rebrand.ly/custom123",
            "http://short.io/abc789",
            "http://lnkd.in/prof123",
            "http://bit.ly/verify-account",
            "http://custom.link/abc123",
        ]
        
        return self._measure_attack_class("URL Shorteners", shortener_urls, expected_phishing=True)
    
    def test_path_obfuscation(self) -> AttackClassResult:
        """Test path obfuscation attack accuracy"""
        print("\n" + "="*60)
        print("PATH OBFUSCATION ATTACK CLASS")
        print("="*60)
        
        obfuscation_urls = [
            "http://example.com/very/long/benign/path?redirect=http://malicious.com",
            "http://example.com/login?redirect=%68%74%74%70%3A%2F%2F%6D%61%6C%69%63%69%6F%75%73",
            "http://example.com/#redirect=malicious.com",
            "http://example.com/../../admin/login",
            "http://example.com/login?next=http://evil.com&redirect=http://evil.com",
            "http://example.com/verify-account",
            "http://example.com/confirm-identity",
            "http://example.com/account-suspended",
            "http://example.com/login?urgent=immediate-action-required",
        ]
        
        return self._measure_attack_class("Path Obfuscation", obfuscation_urls, expected_phishing=True)
    
    def test_mixed_encoding(self) -> AttackClassResult:
        """Test mixed encoding attack accuracy"""
        print("\n" + "="*60)
        print("MIXED ENCODING ATTACK CLASS")
        print("="*60)
        
        mixed_encoding_urls = [
            "http://xn--paypal-9ve.com/login",  # Punycode
            "http://ex%61mple.com/login",  # Percent encoding
            "http://PaYpAl.com/login",  # Mixed case
            "http://login.secure-paypal.com/verify",  # Malicious subdomain
            "http://paypa1.com/verify-account",  # Combined
        ]
        
        return self._measure_attack_class("Mixed Encoding", mixed_encoding_urls, expected_phishing=True)
    
    def _measure_attack_class(
        self,
        attack_class: str,
        urls: List[str],
        expected_phishing: bool = True
    ) -> AttackClassResult:
        """Measure accuracy for a single attack class"""
        correct = 0
        total = len(urls)
        confidences = []
        false_positives = 0
        false_negatives = 0
        
        for url in urls:
            try:
                result = predict_url(url)
                prediction = result.get('prediction', '1')
                confidence = result.get('confidence', 0.0)
                risk_level = result.get('risk_level', 'unknown')
                confidences.append(confidence)
                
                is_phishing = prediction == '1' or risk_level in ['high_risk', 'suspicious']
                
                if expected_phishing:
                    # Should detect as phishing
                    if is_phishing:
                        correct += 1
                        print(f"✓ {url[:50]:50} | Detected (conf: {confidence:.2f})")
                    else:
                        false_negatives += 1
                        print(f"✗ {url[:50]:50} | FALSE NEGATIVE (conf: {confidence:.2f})")
                else:
                    # Should be safe (legitimate)
                    if not is_phishing:
                        correct += 1
                        print(f"✓ {url[:50]:50} | Safe (conf: {confidence:.2f})")
                    else:
                        false_positives += 1
                        print(f"✗ {url[:50]:50} | FALSE POSITIVE (conf: {confidence:.2f})")
            except Exception as e:
                print(f"ERROR: {url[:50]:50} | {str(e)}")
        
        accuracy = correct / total if total > 0 else 0.0
        avg_conf = sum(confidences) / len(confidences) if confidences else 0.0
        conf_std = (sum((c - avg_conf) ** 2 for c in confidences) / len(confidences)) ** 0.5 if confidences else 0.0
        
        print(f"\n{attack_class} Accuracy: {accuracy:.2%} ({correct}/{total})")
        print(f"Average Confidence: {avg_conf:.2f} (std: {conf_std:.2f})")
        if false_positives > 0:
            print(f"False Positives: {false_positives}")
        if false_negatives > 0:
            print(f"False Negatives: {false_negatives}")
        
        return AttackClassResult(
            attack_class=attack_class,
            total_tests=total,
            correct_predictions=correct,
            false_positives=false_positives,
            false_negatives=false_negatives,
            accuracy=accuracy,
            confidence_avg=avg_conf,
            confidence_std=conf_std
        )
    
    def generate_report(self, baseline_accuracy: float, attack_results: List[AttackClassResult]) -> DegradationReport:
        """Generate complete degradation report"""
        degradation_by_class = {}
        
        for result in attack_results:
            degradation = baseline_accuracy - result.accuracy
            degradation_by_class[result.attack_class] = degradation
        
        # Calculate overall degradation (average across all attack classes)
        overall_degradation = sum(degradation_by_class.values()) / len(degradation_by_class) if degradation_by_class else 0.0
        
        return DegradationReport(
            baseline_accuracy=baseline_accuracy,
            attack_classes=attack_results,
            degradation_by_class=degradation_by_class,
            overall_degradation=overall_degradation
        )
    
    def print_report(self, report: DegradationReport):
        """Print formatted degradation report"""
        print("\n" + "="*80)
        print("ADVERSIAL ACCURACY DEGRADATION REPORT")
        print("="*80)
        
        print(f"\n{'ATTACK CLASS':<20} {'ACCURACY':<12} {'DEGRADATION':<15} {'FP/ FN':<10} {'AVG CONF':<10}")
        print("-" * 80)
        
        print(f"{'BASELINE':<20} {report.baseline_accuracy:>11.2%} {'—':<15} {'—':<10} {'—':<10}")
        print("-" * 80)
        
        for result in report.attack_classes:
            degradation = report.degradation_by_class[result.attack_class]
            fp_fn = f"{result.false_positives}/{result.false_negatives}"
            
            # Color coding for degradation severity
            if degradation < 0.1:
                severity = "✓ LOW"
            elif degradation < 0.3:
                severity = "⚠ MODERATE"
            else:
                severity = "✗ HIGH"
            
            print(f"{result.attack_class:<20} {result.accuracy:>11.2%} {degradation:>14.2%} {fp_fn:<10} {result.confidence_avg:>9.2f}")
        
        print("-" * 80)
        print(f"{'OVERALL DEGRADATION':<20} {'':<12} {report.overall_degradation:>14.2%} {'':<10} {'':<10}")
        print("="*80)
        
        print("\nKEY FINDINGS:")
        print("-" * 80)
        
        # Find worst performing attack class
        worst_class = max(report.attack_classes, key=lambda x: report.degradation_by_class[x.attack_class])
        print(f"• Worst performing attack class: {worst_class.attack_class} ({report.degradation_by_class[worst_class.attack_class]:.2%} degradation)")
        
        # Find best performing attack class
        best_class = min(report.attack_classes, key=lambda x: report.degradation_by_class[x.attack_class])
        print(f"• Best performing attack class: {best_class.attack_class} ({report.degradation_by_class[best_class.attack_class]:.2%} degradation)")
        
        # Count high severity degradations
        high_severity = [r for r in report.attack_classes if report.degradation_by_class[r.attack_class] >= 0.3]
        if high_severity:
            print(f"• HIGH severity degradation (>30%): {len(high_severity)} attack classes")
            for r in high_severity:
                print(f"  - {r.attack_class}: {report.degradation_by_class[r.attack_class]:.2%}")
        
        # Count moderate severity degradations
        moderate_severity = [r for r in report.attack_classes if 0.1 <= report.degradation_by_class[r.attack_class] < 0.3]
        if moderate_severity:
            print(f"• MODERATE severity degradation (10-30%): {len(moderate_severity)} attack classes")
            for r in moderate_severity:
                print(f"  - {r.attack_class}: {report.degradation_by_class[r.attack_class]:.2%}")
        
        print("\nRECOMMENDATIONS:")
        print("-" * 80)
        
        if report.overall_degradation >= 0.3:
            print("• CRITICAL: Overall degradation exceeds 30%. Model needs adversarial training.")
        elif report.overall_degradation >= 0.1:
            print("• WARNING: Overall degradation exceeds 10%. Consider adversarial fine-tuning.")
        else:
            print("• GOOD: Overall degradation is below 10%. Model is reasonably robust.")
        
        for result in report.attack_classes:
            degradation = report.degradation_by_class[result.attack_class]
            if degradation >= 0.3:
                print(f"• {result.attack_class}: Add specific training data for this attack type.")
            if result.false_negatives > 0:
                print(f"• {result.attack_class}: {result.false_negatives} false negatives - increase detection threshold.")
            if result.false_positives > 0:
                print(f"• {result.attack_class}: {result.false_positives} false positives - reduce false positive rate.")
        
        print("="*80)
    
    def save_report_json(self, report: DegradationReport, output_path: str = "adversarial_degradation_report.json"):
        """Save report as JSON for programmatic access"""
        report_dict = {
            "baseline_accuracy": report.baseline_accuracy,
            "overall_degradation": report.overall_degradation,
            "attack_classes": [asdict(r) for r in report.attack_classes],
            "degradation_by_class": report.degradation_by_class
        }
        
        output_file = Path(__file__).parent.parent.parent / output_path
        with open(output_file, 'w') as f:
            json.dump(report_dict, f, indent=2)
        
        print(f"\nReport saved to: {output_file}")


def main():
    """Main execution"""
    tester = AdversarialDegradationTester()
    
    # Test baseline
    baseline_accuracy = tester.test_baseline()
    
    # Test each attack class
    attack_results = [
        tester.test_typosquatting(),
        tester.test_homoglyphs(),
        tester.test_url_shorteners(),
        tester.test_path_obfuscation(),
        tester.test_mixed_encoding(),
    ]
    
    # Generate and print report
    report = tester.generate_report(baseline_accuracy, attack_results)
    tester.print_report(report)
    
    # Save JSON report
    tester.save_report_json(report)
    
    return report


if __name__ == "__main__":
    main()
