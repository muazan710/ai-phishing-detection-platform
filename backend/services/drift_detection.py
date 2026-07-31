"""
Data Drift Detection with Evidently
-----------------------------------
Detects drift in incoming URL feature distributions compared to training data.
"""

import pandas as pd
import numpy as np
from evidently import ColumnMapping
from evidently.report import Report
from evidently.metric_preset import DataDriftPreset
from pathlib import Path
import json


class DriftDetector:
    """Detects data drift in URL features."""
    
    def __init__(self, reference_data_path: str, feature_order_path: str):
        """
        Initialize drift detector with reference (training) data.
        
        Args:
            reference_data_path: Path to training dataset
            feature_order_path: Path to feature order JSON
        """
        # Load reference data
        self.reference_data = pd.read_csv(reference_data_path)
        
        # Load feature order
        with open(feature_order_path) as f:
            feature_order = json.load(f)["feature_order"]
        
        # Select only the features used by the model
        self.reference_data = self.reference_data[feature_order].fillna(0)
        
        # Column mapping for Evidently
        self.column_mapping = ColumnMapping()
        self.column_mapping.numerical_features = feature_order
        
        print(f"Loaded reference data: {self.reference_data.shape}")
        print(f"Features: {len(feature_order)}")
    
    def detect_drift(self, current_data: pd.DataFrame, threshold: float = 0.5) -> dict:
        """
        Detect drift in current data compared to reference.
        
        Args:
            current_data: Current data to check for drift
            threshold: Drift threshold (default 0.5)
            
        Returns:
            dict: Drift detection results
        """
        # Ensure current data has same columns
        current_data = current_data[self.column_mapping.numerical_features].fillna(0)
        
        # Create drift report
        drift_report = Report(metrics=[DataDriftPreset()])
        
        drift_report.run(
            reference_data=self.reference_data,
            current_data=current_data,
            column_mapping=self.column_mapping
        )
        
        # Get drift results
        drift_results = drift_report.as_dict()
        
        # Extract drift score
        drift_score = drift_results.get("metrics", {}).get("data_drift", {}).get("dataset_drift", 0)
        
        # Determine if drift is detected
        drift_detected = drift_score > threshold
        
        # Get feature-level drift
        feature_drift = {}
        for metric in drift_results.get("metrics", {}).get("data_drift", {}).get("drift_by_columns", {}).get("values", []):
            feature_drift[metric["column"]] = {
                "drift_score": metric.get("drift_score", 0),
                "drift_detected": metric.get("drift_detected", False)
            }
        
        return {
            "drift_detected": drift_detected,
            "drift_score": drift_score,
            "threshold": threshold,
            "feature_drift": feature_drift,
            "report": drift_results
        }
    
    def save_drift_report(self, drift_results: dict, output_path: str):
        """
        Save drift report to file.
        
        Args:
            drift_results: Drift detection results
            output_path: Path to save report
        """
        with open(output_path, 'w') as f:
            json.dump(drift_results, f, indent=2, default=str)
        
        print(f"Drift report saved to: {output_path}")


def simulate_drift_detection():
    """Simulate drift detection with sample data."""
    PROJECT_ROOT = Path(__file__).parent.parent.parent
    DATASET_PATH = PROJECT_ROOT / "dataset" / "processed" / "master_dataset.csv"
    FEATURE_ORDER_PATH = PROJECT_ROOT / "model" / "feature_order.json"
    
    # Initialize drift detector
    detector = DriftDetector(str(DATASET_PATH), str(FEATURE_ORDER_PATH))
    
    # Simulate current data (sample from reference)
    current_data = detector.reference_data.sample(n=1000, random_state=42)
    
    # Detect drift
    drift_results = detector.detect_drift(current_data)
    
    print("\nDrift Detection Results:")
    print(f"Drift Detected: {drift_results['drift_detected']}")
    print(f"Drift Score: {drift_results['drift_score']:.4f}")
    print(f"Threshold: {drift_results['threshold']}")
    
    print("\nFeature-Level Drift:")
    for feature, info in drift_results['feature_drift'].items():
        if info['drift_detected']:
            print(f"  {feature}: {info['drift_score']:.4f} (DRIFT)")
    
    # Save report
    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    
    report_path = results_dir / "drift_report.json"
    detector.save_drift_report(drift_results, str(report_path))
    
    return drift_results


if __name__ == "__main__":
    simulate_drift_detection()
