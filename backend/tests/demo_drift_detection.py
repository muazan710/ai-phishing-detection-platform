"""
Demo: Data Drift Detection with Evidently
-----------------------------------------
Demonstrates drift detection comparing incoming URL feature distributions
against training data. Phishing patterns change monthly, so static models
degrade silently without drift monitoring.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.drift_detection import get_drift_detector, initialize_drift_detection, simulate_drift_detection
from pathlib import Path
import pandas as pd
import numpy as np


def demo_drift_detection():
    """Demonstrate drift detection with real training data."""
    print("=" * 80)
    print("DEMO: Data Drift Detection with Evidently")
    print("=" * 80)
    
    PROJECT_ROOT = Path(__file__).parent.parent.parent
    DATASET_PATH = PROJECT_ROOT / "dataset" / "processed" / "master_dataset.csv"
    FEATURE_ORDER_PATH = PROJECT_ROOT / "model" / "feature_order.json"
    
    if not DATASET_PATH.exists() or not FEATURE_ORDER_PATH.exists():
        print("\n❌ Required files not found:")
        print(f"   Dataset: {DATASET_PATH}")
        print(f"   Feature Order: {FEATURE_ORDER_PATH}")
        return
    
    print("\n1. Initializing drift detector with training data...")
    print("-" * 80)
    
    # Initialize drift detector
    detector = initialize_drift_detection(str(DATASET_PATH), str(FEATURE_ORDER_PATH))
    
    print(f"   Reference samples: {len(detector.reference_data)}")
    print(f"   Features: {len(detector.column_mapping.numerical_features)}")
    print(f"   Buffer size: {detector.buffer_size}")
    
    print("\n2. Simulating normal traffic (no drift)...")
    print("-" * 80)
    
    # Sample from reference data (simulates normal traffic)
    normal_traffic = detector.reference_data.sample(n=500, random_state=42)
    
    # Add samples to buffer
    for _, row in normal_traffic.iterrows():
        detector.add_sample(row.to_dict())
    
    # Check drift
    normal_drift_result = detector.check_drift()
    
    print(f"   Drift Detected: {normal_drift_result['drift_detected']}")
    print(f"   Drift Score: {normal_drift_result['drift_score']:.4f}")
    print(f"   Samples Analyzed: {normal_drift_result['samples_analyzed']}")
    
    print("\n3. Simulating drifted traffic (phishing pattern change)...")
    print("-" * 80)
    
    # Create drifted data by modifying features
    drifted_traffic = detector.reference_data.sample(n=500, random_state=43).copy()
    
    # Simulate phishing pattern changes:
    # - Increase URL entropy (attackers use more complex URLs)
    # - Increase domain length (newer phishing domains are longer)
    # - Increase suspicious TLD usage
    drifted_traffic['entropy_url'] = drifted_traffic['entropy_url'] * 1.5
    drifted_traffic['domain_length'] = drifted_traffic['domain_length'] * 1.3
    drifted_traffic['has_suspicious_tld'] = drifted_traffic['has_suspicious_tld'].apply(lambda x: min(x + 0.3, 1.0))
    
    # Add drifted samples to buffer
    for _, row in drifted_traffic.iterrows():
        detector.add_sample(row.to_dict())
    
    # Check drift
    drifted_drift_result = detector.check_drift()
    
    print(f"   Drift Detected: {drifted_drift_result['drift_detected']}")
    print(f"   Drift Score: {drifted_drift_result['drift_score']:.4f}")
    print(f"   Samples Analyzed: {drifted_drift_result['samples_analyzed']}")
    
    print("\n4. Feature-level drift analysis...")
    print("-" * 80)
    
    drifting_features = []
    for feature, info in drifted_drift_result['feature_drift'].items():
        if info['drift_detected']:
            drifting_features.append(f"{feature}: {info['drift_score']:.4f}")
            print(f"   ⚠️  {feature}: {info['drift_score']:.4f} (DRIFT)")
    
    if not drifting_features:
        print("   No significant feature-level drift detected")
    
    print("\n5. Drift history summary...")
    print("-" * 80)
    
    summary = detector.get_drift_summary()
    print(f"   Total Checks: {summary['total_checks']}")
    print(f"   Drift Detected Count: {summary['drift_detected_count']}")
    print(f"   Average Drift Score: {summary['avg_drift_score']:.4f}")
    print(f"   Max Drift Score: {summary['max_drift_score']:.4f}")
    print(f"   Min Drift Score: {summary['min_drift_score']:.4f}")
    print(f"   Last Check Time: {summary['last_check_time']}")
    
    print("\n6. Comparison: Normal vs Drifted Traffic")
    print("-" * 80)
    print(f"   Normal Traffic Drift Score: {normal_drift_result['drift_score']:.4f}")
    print(f"   Drifted Traffic Drift Score: {drifted_drift_result['drift_score']:.4f}")
    print(f"   Drift Increase: {(drifted_drift_result['drift_score'] - normal_drift_result['drift_score']):.4f}")
    
    print("\n7. Business Impact Analysis")
    print("-" * 80)
    if drifted_drift_result['drift_detected']:
        print("   ⚠️  DRIFT DETECTED - Model performance may be degrading")
        print("   Recommended actions:")
        print("   - Retrain model with recent data")
        print("   - Investigate new phishing patterns")
        print("   - Update feature engineering")
        print("   - Monitor prediction accuracy")
    else:
        print("   ✅ No significant drift detected")
        print("   Model performance is stable")
    
    print("\n8. Saving drift report...")
    print("-" * 80)
    
    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    
    report_path = results_dir / "drift_detection_report.json"
    detector.save_drift_report(drifted_drift_result, str(report_path))
    
    print(f"   Report saved to: {report_path}")
    
    return {
        "normal_drift": normal_drift_result,
        "drifted_drift": drifted_drift_result,
        "summary": summary
    }


def demo_monthly_drift_monitoring():
    """Demonstrate how drift monitoring would work over time."""
    print("\n\n" + "=" * 80)
    print("DEMO: Monthly Drift Monitoring Simulation")
    print("=" * 80)
    
    print("\nScenario: Phishing patterns change monthly")
    print("-" * 80)
    print("Month 1: Model trained on January data")
    print("Month 2: February traffic - slight pattern changes")
    print("Month 3: March traffic - significant pattern changes")
    print("Month 4: April traffic - major new phishing techniques")
    
    PROJECT_ROOT = Path(__file__).parent.parent.parent
    DATASET_PATH = PROJECT_ROOT / "dataset" / "processed" / "master_dataset.csv"
    FEATURE_ORDER_PATH = PROJECT_ROOT / "model" / "feature_order.json"
    
    if not DATASET_PATH.exists() or not FEATURE_ORDER_PATH.exists():
        print("\n❌ Required files not found")
        return
    
    detector = initialize_drift_detection(str(DATASET_PATH), str(FEATURE_ORDER_PATH))
    
    monthly_drift_scores = []
    
    for month in range(1, 5):
        print(f"\nMonth {month}:")
        print("-" * 80)
        
        # Simulate monthly traffic with increasing drift
        monthly_traffic = detector.reference_data.sample(n=500, random_state=month * 10)
        
        # Apply drift based on month
        drift_factor = 1.0 + (month * 0.2)  # Increasing drift each month
        monthly_traffic['entropy_url'] = monthly_traffic['entropy_url'] * drift_factor
        monthly_traffic['domain_length'] = monthly_traffic['domain_length'] * drift_factor
        
        # Add samples
        for _, row in monthly_traffic.iterrows():
            detector.add_sample(row.to_dict())
        
        # Check drift
        result = detector.check_drift()
        monthly_drift_scores.append(result['drift_score'])
        
        print(f"   Drift Score: {result['drift_score']:.4f}")
        print(f"   Drift Detected: {result['drift_detected']}")
        
        if result['drift_detected']:
            print(f"   ⚠️  Model retraining recommended")
    
    print("\nMonthly Drift Trend:")
    print("-" * 80)
    for month, score in enumerate(monthly_drift_scores, 1):
        status = "⚠️ DRIFT" if score > 0.5 else "✅ OK"
        print(f"   Month {month}: {score:.4f} ({status})")
    
    print("\nKey Insight:")
    print("-" * 80)
    print("Without drift monitoring, static models degrade silently as phishing")
    print("patterns evolve. Monthly drift checks enable proactive model updates.")


def main():
    """Run all drift detection demos."""
    try:
        # Demo 1: Basic drift detection
        demo_drift_detection()
        
        # Demo 2: Monthly drift monitoring
        demo_monthly_drift_monitoring()
        
        print("\n\n" + "=" * 80)
        print("DATA DRIFT DETECTION DEMO COMPLETE")
        print("=" * 80)
        print("\nKey Takeaways:")
        print("- Evidently compares incoming feature distributions to training data")
        print("- Drift detection identifies when phishing patterns change")
        print("- Buffer-based analysis enables efficient real-time monitoring")
        print("- Feature-level drift shows which URL characteristics changed")
        print("- Monthly drift checks prevent silent model degradation")
        print("- Prometheus integration enables alerting on drift detection")
        
    except Exception as e:
        print(f"\n❌ Demo failed: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
