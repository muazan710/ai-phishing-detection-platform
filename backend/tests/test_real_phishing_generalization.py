"""
Real Phishing URL Generalization Test

Tests the model against real phishing URLs from OpenPhish/PhishTank feeds
to measure generalization beyond synthetic training data.
"""

import sys
import json
from pathlib import Path
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
from collections import defaultdict
import random

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.prediction_service import predict_url


@dataclass
class GeneralizationResult:
    """Results for generalization test"""
    dataset_type: str  # 'real' or 'synthetic'
    total_urls: int
    detected_as_phishing: int
    false_negatives: int
    accuracy: float
    confidence_avg: float
    confidence_std: float
    risk_level_distribution: Dict[str, int]


class RealPhishingGeneralizationTester:
    """Tests model generalization on real phishing URLs"""
    
    def __init__(self):
        self.results = {}
    
    def load_real_urls(self, path: str = "real_phishing_urls.json") -> List[str]:
        """Load real phishing URLs from file"""
        input_file = Path(__file__).parent.parent.parent / path
        
        if not input_file.exists():
            print(f"✗ Real phishing URLs file not found: {path}")
            print("  Run fetch_real_phishing_urls.py first")
            return []
        
        with open(input_file, 'r') as f:
            data = json.load(f)
        
        urls = data.get('urls', [])
        print(f"✓ Loaded {len(urls)} real phishing URLs from {path}")
        
        return urls
    
    def generate_synthetic_urls(self, count: int = 100) -> List[str]:
        """Generate synthetic phishing URLs (similar to training data)"""
        print(f"Generating {count} synthetic phishing URLs...")
        
        # Patterns similar to what generate_dataset.py would create
        patterns = [
            "http://{domain}/login",
            "http://{domain}/signin",
            "http://{domain}/account",
            "http://{domain}/verify",
            "http://{domain}/secure",
            "http://{domain}/auth",
            "http://{domain}/update",
            "http://{domain}/confirm",
        ]
        
        # Suspicious domains (synthetic)
        suspicious_domains = [
            "secure-login-verify.com",
            "account-security-check.com",
            "verify-identity-now.com",
            "secure-account-access.com",
            "login-verification.com",
            "account-update-required.com",
            "secure-signin.com",
            "verify-account-info.com",
            "security-check-login.com",
            "account-verify-now.com",
            "secure-login-page.com",
            "verify-signin.com",
            "account-security-verify.com",
            "login-secure-check.com",
            "verify-account-login.com",
        ]
        
        urls = []
        for _ in range(count):
            domain = random.choice(suspicious_domains)
            pattern = random.choice(patterns)
            url = pattern.format(domain=domain)
            urls.append(url)
        
        print(f"✓ Generated {len(urls)} synthetic phishing URLs")
        
        return urls
    
    def test_urls(self, urls: List[str], dataset_type: str) -> GeneralizationResult:
        """Test model against a list of URLs"""
        print(f"\n{'='*60}")
        print(f"Testing {dataset_type.upper()} DATASET")
        print(f"{'='*60}")
        
        detected = 0
        total = len(urls)
        confidences = []
        risk_levels = defaultdict(int)
        
        # Sample if too many URLs
        test_urls = urls[:100] if len(urls) > 100 else urls
        
        for i, url in enumerate(test_urls):
            try:
                result = predict_url(url)
                prediction = result.get('prediction', '1')
                confidence = result.get('confidence', 0.0)
                risk_level = result.get('risk_level', 'unknown')
                
                confidences.append(confidence)
                risk_levels[risk_level] += 1
                
                is_phishing = prediction == '1' or risk_level in ['high_risk', 'suspicious']
                
                if is_phishing:
                    detected += 1
                    if i < 10:  # Show first 10
                        print(f"✓ {url[:50]:50} | Detected (conf: {confidence:.2f}, risk: {risk_level})")
                else:
                    if i < 10:  # Show first 10
                        print(f"✗ {url[:50]:50} | FALSE NEGATIVE (conf: {confidence:.2f}, risk: {risk_level})")
                
            except Exception as e:
                print(f"ERROR: {url[:50]:50} | {str(e)}")
        
        accuracy = detected / total if total > 0 else 0.0
        avg_conf = sum(confidences) / len(confidences) if confidences else 0.0
        conf_std = (sum((c - avg_conf) ** 2 for c in confidences) / len(confidences)) ** 0.5 if confidences else 0.0
        
        print(f"\n{dataset_type.capitalize()} Dataset Results:")
        print(f"  Total URLs: {total}")
        print(f"  Detected as Phishing: {detected} ({accuracy:.2%})")
        print(f"  False Negatives: {total - detected}")
        print(f"  Average Confidence: {avg_conf:.2f} (std: {conf_std:.2f})")
        print(f"  Risk Level Distribution:")
        for level, count in sorted(risk_levels.items()):
            print(f"    {level}: {count} ({count/total:.1%})")
        
        return GeneralizationResult(
            dataset_type=dataset_type,
            total_urls=total,
            detected_as_phishing=detected,
            false_negatives=total - detected,
            accuracy=accuracy,
            confidence_avg=avg_conf,
            confidence_std=conf_std,
            risk_level_distribution=dict(risk_levels)
        )
    
    def compare_performance(self, real_result: GeneralizationResult, synthetic_result: GeneralizationResult):
        """Compare real vs synthetic dataset performance"""
        print(f"\n{'='*80}")
        print("GENERALIZATION COMPARISON REPORT")
        print(f"{'='*80}")
        
        print(f"\n{'METRIC':<30} {'REAL':<15} {'SYNTHETIC':<15} {'DIFFERENCE':<15}")
        print("-" * 80)
        
        accuracy_diff = real_result.accuracy - synthetic_result.accuracy
        print(f"{'Accuracy':<30} {real_result.accuracy:>14.2%} {synthetic_result.accuracy:>14.2%} {accuracy_diff:>14.2%}")
        
        conf_diff = real_result.confidence_avg - synthetic_result.confidence_avg
        print(f"{'Avg Confidence':<30} {real_result.confidence_avg:>14.2f} {synthetic_result.confidence_avg:>14.2f} {conf_diff:>14.2f}")
        
        fn_diff = real_result.false_negatives - synthetic_result.false_negatives
        print(f"{'False Negatives':<30} {real_result.false_negatives:>14} {synthetic_result.false_negatives:>14} {fn_diff:>14}")
        
        print("\n" + "-" * 80)
        
        # Generalization gap analysis
        generalization_gap = synthetic_result.accuracy - real_result.accuracy
        
        print(f"\nGENERALIZATION GAP: {generalization_gap:.2%}")
        
        if generalization_gap < 0.05:
            print("✓ EXCELLENT: Model generalizes well to real phishing URLs")
        elif generalization_gap < 0.15:
            print("⚠ GOOD: Model generalizes reasonably, but some gap exists")
        elif generalization_gap < 0.30:
            print("✗ MODERATE: Model shows significant generalization gap")
        else:
            print("✗ CRITICAL: Model fails to generalize to real phishing URLs")
        
        # Risk level comparison
        print(f"\nRISK LEVEL DISTRIBUTION:")
        print(f"{'Risk Level':<20} {'REAL':<15} {'SYNTHETIC':<15}")
        print("-" * 50)
        
        all_levels = set(real_result.risk_level_distribution.keys()) | set(synthetic_result.risk_level_distribution.keys())
        for level in sorted(all_levels):
            real_count = real_result.risk_level_distribution.get(level, 0)
            real_pct = real_count / real_result.total_urls if real_result.total_urls > 0 else 0
            synth_count = synthetic_result.risk_level_distribution.get(level, 0)
            synth_pct = synth_count / synthetic_result.total_urls if synthetic_result.total_urls > 0 else 0
            print(f"{level:<20} {real_pct:>14.1%} {synth_pct:>14.1%}")
        
        # Recommendations
        print(f"\n{'='*80}")
        print("RECOMMENDATIONS")
        print(f"{'='*80}")
        
        if generalization_gap >= 0.15:
            print("• Add real phishing URLs to training dataset")
            print("• Implement adversarial training with real-world examples")
            print("• Consider data augmentation with real phishing patterns")
        
        if real_result.false_negatives > synthetic_result.false_negatives:
            print("• Model is less effective on real phishing URLs")
            print("• Investigate which real-world patterns are being missed")
        
        if real_result.confidence_avg < synthetic_result.confidence_avg:
            print("• Model is less confident on real phishing URLs")
            print("• May indicate feature mismatch between training and real data")
        
        if 'safe' in real_result.risk_level_distribution:
            safe_count = real_result.risk_level_distribution['safe']
            safe_pct = safe_count / real_result.total_urls
            print(f"• {safe_pct:.1%} of real phishing URLs classified as SAFE - critical issue")
        
        print("="*80)
    
    def save_report(self, real_result: GeneralizationResult, synthetic_result: GeneralizationResult, 
                   output_path: str = "generalization_report.json"):
        """Save generalization report as JSON"""
        report = {
            'real_dataset': asdict(real_result),
            'synthetic_dataset': asdict(synthetic_result),
            'generalization_gap': synthetic_result.accuracy - real_result.accuracy,
            'generated_at': str(Path(__file__).stat().st_mtime)
        }
        
        output_file = Path(__file__).parent.parent.parent / output_path
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\nReport saved to: {output_file}")


def main():
    """Main execution"""
    tester = RealPhishingGeneralizationTester()
    
    print("="*60)
    print("REAL PHISHING URL GENERALIZATION TEST")
    print("="*60)
    
    # Load real phishing URLs
    real_urls = tester.load_real_urls()
    if not real_urls:
        print("\n✗ No real phishing URLs available")
        print("  Run fetch_real_phishing_urls.py first")
        return
    
    # Generate synthetic phishing URLs
    synthetic_urls = tester.generate_synthetic_urls(count=len(real_urls))
    
    # Test both datasets
    real_result = tester.test_urls(real_urls, 'real')
    synthetic_result = tester.test_urls(synthetic_urls, 'synthetic')
    
    # Compare performance
    tester.compare_performance(real_result, synthetic_result)
    
    # Save report
    tester.save_report(real_result, synthetic_result)
    
    return real_result, synthetic_result


if __name__ == "__main__":
    main()
