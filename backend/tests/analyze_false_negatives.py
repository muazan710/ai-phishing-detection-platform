"""
False Negative Analysis

Analyzes the false negatives from real phishing URL tests to understand
what patterns are being missed by the model.
"""

import sys
import json
from pathlib import Path
from typing import Dict, List
from collections import defaultdict

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.prediction_service import predict_url
from services.feature_extractor import extract_features


def analyze_false_negatives(urls: List[str]) -> Dict:
    """Analyze false negatives to understand missed patterns"""
    print("="*60)
    print("FALSE NEGATIVE ANALYSIS")
    print("="*60)
    
    false_negatives = []
    patterns = defaultdict(int)
    feature_analysis = defaultdict(list)
    
    for url in urls:
        try:
            result = predict_url(url)
            prediction = result.get('prediction', '1')
            risk_level = result.get('risk_level', 'unknown')
            
            is_phishing = prediction == '1' or risk_level in ['high_risk', 'suspicious']
            
            if not is_phishing:
                false_negatives.append({
                    'url': url,
                    'prediction': prediction,
                    'risk_level': risk_level,
                    'confidence': result.get('confidence', 0.0),
                    'raw_features': result.get('raw_features', {})
                })
                
                # Extract features for pattern analysis
                features = extract_features(url)
                
                # Check for specific patterns
                if features.get('_has_malicious_redirect'):
                    patterns['malicious_redirect'] += 1
                if features.get('_has_credential_harvesting'):
                    patterns['credential_harvesting'] += 1
                if features.get('_is_typosquatting'):
                    patterns['typosquatting'] += 1
                if features.get('_has_url_encoding'):
                    patterns['url_encoding'] += 1
                if features.get('_redirect_param_count', 0) >= 2:
                    patterns['multiple_redirects'] += 1
                
                # Analyze feature values
                for key, value in features.items():
                    if not key.startswith('_'):
                        feature_analysis[key].append(value)
                
        except Exception as e:
            print(f"ERROR analyzing {url}: {e}")
    
    print(f"\nTotal False Negatives: {len(false_negatives)}")
    print(f"False Negative Rate: {len(false_negatives)/len(urls):.2%}")
    
    # Pattern analysis
    print("\n" + "="*60)
    print("PATTERN ANALYSIS")
    print("="*60)
    
    if patterns:
        print("\nAdversarial patterns detected in false negatives:")
        for pattern, count in sorted(patterns.items(), key=lambda x: x[1], reverse=True):
            pct = count / len(false_negatives) if false_negatives else 0
            print(f"  {pattern}: {count} ({pct:.1%})")
    else:
        print("  No adversarial patterns detected - model features not catching these")
    
    # Feature analysis
    print("\n" + "="*60)
    print("FEATURE VALUE ANALYSIS")
    print("="*60)
    
    for feature, values in feature_analysis.items():
        if values:
            avg = sum(values) / len(values)
            print(f"  {feature}: avg={avg:.3f}")
    
    # Show examples
    print("\n" + "="*60)
    print("FALSE NEGATIVE EXAMPLES")
    print("="*60)
    
    for fn in false_negatives[:10]:
        print(f"\nURL: {fn['url']}")
        print(f"  Prediction: {fn['prediction']}, Risk: {fn['risk_level']}, Confidence: {fn['confidence']:.2f}")
        
        features = fn['raw_features']
        if features.get('_is_typosquatting'):
            print(f"  ⚠ Typosquatting detected: {features.get('_typosquatting_target')}")
        if features.get('_has_malicious_redirect'):
            print(f"  ⚠ Malicious redirect detected")
        if features.get('_has_credential_harvesting'):
            print(f"  ⚠ Credential harvesting pattern detected")
        if features.get('_has_url_encoding'):
            print(f"  ⚠ URL encoding detected")
        if features.get('_redirect_param_count', 0) >= 2:
            print(f"  ⚠ Multiple redirect parameters: {features.get('_redirect_param_count')}")
    
    return {
        'total_false_negatives': len(false_negatives),
        'false_negative_rate': len(false_negatives) / len(urls) if urls else 0,
        'patterns': dict(patterns),
        'false_negatives': false_negatives
    }


def main():
    """Main execution"""
    # Load real phishing URLs
    input_file = Path(__file__).parent.parent.parent / "real_phishing_urls.json"
    
    if not input_file.exists():
        print("✗ real_phishing_urls.json not found")
        print("  Run fetch_real_phishing_urls.py first")
        return
    
    with open(input_file, 'r') as f:
        data = json.load(f)
    
    urls = data.get('urls', [])
    
    if not urls:
        print("✗ No URLs found in real_phishing_urls.json")
        return
    
    # Analyze false negatives
    analysis = analyze_false_negatives(urls)
    
    # Save analysis
    output_file = Path(__file__).parent.parent.parent / "false_negative_analysis.json"
    with open(output_file, 'w') as f:
        json.dump(analysis, f, indent=2)
    
    print(f"\nAnalysis saved to: {output_file}")
    
    return analysis


if __name__ == "__main__":
    main()
