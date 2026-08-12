"""
Adversarial Model Testing

Tests the adversarial model against real phishing URLs to measure
improvement over the original model.
"""

import sys
import json
import joblib
import numpy as np
from pathlib import Path
from typing import Dict, List

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.feature_extractor import build_feature_vector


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


def load_original_model():
    """Load the original model"""
    model_dir = Path(__file__).parent.parent.parent / "model"
    model_path = model_dir / "final_model.joblib"
    feature_order_path = model_dir / "feature_order.json"
    
    if not model_path.exists():
        print(f"✗ Original model not found: {model_path}")
        return None, None
    
    model = joblib.load(model_path)
    
    with open(feature_order_path) as f:
        feature_order = json.load(f)["feature_order"]
    
    print(f"✓ Loaded original model with {len(feature_order)} features")
    
    return model, feature_order


def load_adversarial_model():
    """Load the adversarial model"""
    model_dir = Path(__file__).parent.parent.parent / "model"
    model_path = model_dir / "adversarial_model.joblib"
    feature_order_path = model_dir / "adversarial_feature_order.json"
    
    if not model_path.exists():
        print(f"✗ Adversarial model not found: {model_path}")
        return None, None
    
    model = joblib.load(model_path)
    
    with open(feature_order_path) as f:
        feature_order = json.load(f)["feature_order"]
    
    print(f"✓ Loaded adversarial model with {len(feature_order)} features")
    
    return model, feature_order


def test_model(model, feature_order: list, urls: List[str], model_name: str) -> Dict:
    """Test model against URLs"""
    print(f"\n{'='*60}")
    print(f"TESTING {model_name.upper()}")
    print(f"{'='*60}")
    
    detected = 0
    total = len(urls)
    confidences = []
    false_negatives = []
    
    for i, url in enumerate(urls):
        try:
            feature_vector, _ = build_feature_vector(url, feature_order)
            X = np.array([feature_vector])
            
            prediction = model.predict(X)[0]
            confidence = model.predict_proba(X)[0, 1]
            
            confidences.append(confidence)
            
            is_phishing = prediction == 1
            
            if is_phishing:
                detected += 1
                if i < 10:
                    print(f"✓ {url[:50]:50} | Detected (conf: {confidence:.2f})")
            else:
                false_negatives.append({
                    'url': url,
                    'confidence': confidence
                })
                if i < 10:
                    print(f"✗ {url[:50]:50} | FALSE NEGATIVE (conf: {confidence:.2f})")
                
        except Exception as e:
            print(f"ERROR: {url[:50]:50} | {str(e)}")
    
    accuracy = detected / total if total > 0 else 0.0
    avg_conf = sum(confidences) / len(confidences) if confidences else 0.0
    conf_std = np.std(confidences) if confidences else 0.0
    
    print(f"\n{model_name.capitalize()} Results:")
    print(f"  Total URLs: {total}")
    print(f"  Detected as Phishing: {detected} ({accuracy:.2%})")
    print(f"  False Negatives: {total - detected}")
    print(f"  Average Confidence: {avg_conf:.2f} (std: {conf_std:.2f})")
    
    return {
        'model_name': model_name,
        'total_urls': total,
        'detected': detected,
        'false_negatives': len(false_negatives),
        'accuracy': accuracy,
        'avg_confidence': avg_conf,
        'confidence_std': conf_std,
        'false_negative_details': false_negatives
    }


def compare_models(original_results: Dict, adversarial_results: Dict):
    """Compare model performance"""
    print(f"\n{'='*80}")
    print("MODEL COMPARISON REPORT")
    print(f"{'='*80}")
    
    print(f"\n{'METRIC':<30} {'ORIGINAL':<15} {'ADVERSARIAL':<15} {'IMPROVEMENT':<15}")
    print("-" * 80)
    
    accuracy_improvement = adversarial_results['accuracy'] - original_results['accuracy']
    print(f"{'Accuracy':<30} {original_results['accuracy']:>14.2%} {adversarial_results['accuracy']:>14.2%} {accuracy_improvement:>14.2%}")
    
    fn_improvement = original_results['false_negatives'] - adversarial_results['false_negatives']
    print(f"{'False Negatives':<30} {original_results['false_negatives']:>14} {adversarial_results['false_negatives']:>14} {fn_improvement:>14}")
    
    conf_improvement = adversarial_results['avg_confidence'] - original_results['avg_confidence']
    print(f"{'Avg Confidence':<30} {original_results['avg_confidence']:>14.2f} {adversarial_results['avg_confidence']:>14.2f} {conf_improvement:>14.2f}")
    
    print("\n" + "-" * 80)
    
    if accuracy_improvement > 0:
        print(f"✓ Adversarial model improved accuracy by {accuracy_improvement:.2%}")
    else:
        print(f"✗ Adversarial model decreased accuracy by {abs(accuracy_improvement):.2%}")
    
    if fn_improvement > 0:
        print(f"✓ Adversarial model reduced false negatives by {fn_improvement}")
    else:
        print(f"✗ Adversarial model increased false negatives by {abs(fn_improvement)}")


def main():
    """Main execution"""
    print("="*60)
    print("ADVERSARIAL MODEL TESTING")
    print("="*60)
    
    # Load real phishing URLs
    urls = load_real_phishing_urls()
    if not urls:
        print("\n✗ No real phishing URLs available")
        return
    
    # Load models
    original_model, original_feature_order = load_original_model()
    if not original_model:
        print("\n✗ Failed to load original model")
        return
    
    adversarial_model, adversarial_feature_order = load_adversarial_model()
    if not adversarial_model:
        print("\n✗ Failed to load adversarial model")
        return
    
    # Test original model
    original_results = test_model(original_model, original_feature_order, urls, "original")
    
    # Test adversarial model
    adversarial_results = test_model(adversarial_model, adversarial_feature_order, urls, "adversarial")
    
    # Compare models
    compare_models(original_results, adversarial_results)
    
    # Save results
    results = {
        'original': original_results,
        'adversarial': adversarial_results,
        'improvement': {
            'accuracy': adversarial_results['accuracy'] - original_results['accuracy'],
            'false_negatives': original_results['false_negatives'] - adversarial_results['false_negatives'],
            'avg_confidence': adversarial_results['avg_confidence'] - original_results['avg_confidence']
        }
    }
    
    output_file = Path(__file__).parent.parent.parent / "adversarial_model_comparison.json"
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"\nResults saved to: {output_file}")


if __name__ == "__main__":
    main()
