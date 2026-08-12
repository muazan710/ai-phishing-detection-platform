"""
Live Adversarial Model Testing

Tests the live prediction service with adversarial model against real phishing URLs.
"""

import sys
import json
from pathlib import Path
from typing import List

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.prediction_service import predict_url


def load_real_phishing_urls(path: str = "real_phishing_urls.json") -> List[str]:
    """Load real phishing URLs from file"""
    input_file = Path(__file__).parent.parent.parent / path
    
    if not input_file.exists():
        print(f"✗ Real phishing URLs file not found: {path}")
        return []
    
    with open(input_file, 'r') as f:
        data = json.load(f)
    
    urls = data.get('urls', [])
    print(f"✓ Loaded {len(urls)} real phishing URLs from {path}")
    
    return urls


def test_live_prediction(urls: List[str]):
    """Test live prediction service against URLs"""
    print("\n" + "="*60)
    print("TESTING LIVE PREDICTION SERVICE")
    print("="*60)
    
    detected = 0
    total = len(urls)
    high_risk_count = 0
    suspicious_count = 0
    safe_count = 0
    
    for i, url in enumerate(urls):
        try:
            result = predict_url(url)
            
            risk_level = result.get('risk_level', 'unknown')
            confidence = result.get('confidence', 0.0)
            
            if risk_level == 'high_risk':
                high_risk_count += 1
                detected += 1
                if i < 10:
                    print(f"✓ {url[:50]:50} | HIGH_RISK (conf: {confidence:.2f})")
            elif risk_level == 'suspicious':
                suspicious_count += 1
                detected += 1
                if i < 10:
                    print(f"✓ {url[:50]:50} | SUSPICIOUS (conf: {confidence:.2f})")
            else:
                safe_count += 1
                if i < 10:
                    print(f"✗ {url[:50]:50} | SAFE (conf: {confidence:.2f})")
                
        except Exception as e:
            print(f"ERROR: {url[:50]:50} | {str(e)}")
    
    accuracy = detected / total if total > 0 else 0.0
    
    print(f"\n{'='*60}")
    print("LIVE PREDICTION RESULTS")
    print(f"{'='*60}")
    print(f"Total URLs: {total}")
    print(f"Detected as Phishing (High Risk): {high_risk_count}")
    print(f"Detected as Phishing (Suspicious): {suspicious_count}")
    print(f"Classified as Safe: {safe_count}")
    print(f"Total Detection Rate: {accuracy:.2%}")
    print(f"{'='*60}")
    
    return {
        'total_urls': total,
        'high_risk': high_risk_count,
        'suspicious': suspicious_count,
        'safe': safe_count,
        'detected': detected,
        'accuracy': accuracy
    }


def main():
    """Main execution"""
    print("="*60)
    print("LIVE ADVERSARIAL MODEL TESTING")
    print("="*60)
    
    # Load real phishing URLs
    urls = load_real_phishing_urls()
    if not urls:
        print("\n✗ No real phishing URLs available")
        return
    
    # Test live prediction
    results = test_live_prediction(urls)
    
    print(f"\n✓ Live adversarial model test complete")
    print(f"Detection rate: {results['accuracy']:.2%}")


if __name__ == "__main__":
    main()
