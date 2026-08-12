"""
Data Drift Detection with Evidently
-----------------------------------
Detects drift in incoming URL feature distributions compared to training data.
Phishing patterns change monthly, so static models degrade silently without drift monitoring.
"""

import pandas as pd
import numpy as np
from evidently import ColumnMapping
from evidently.report import Report
from evidently.metric_preset import DataDriftPreset
from pathlib import Path
import json
from typing import Dict, List, Optional
from collections import deque
import structlog

logger = structlog.get_logger()


class DriftDetector:
    """Detects data drift in URL features with buffering and periodic analysis."""
    
    def __init__(self, reference_data_path: str, feature_order_path: str, buffer_size: int = 1000):
        """
        Initialize drift detector with reference (training) data.
        
        Args:
            reference_data_path: Path to training dataset
            feature_order_path: Path to feature order JSON
            buffer_size: Number of samples to buffer before drift analysis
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
        
        # Buffer for incoming data
        self.buffer_size = buffer_size
        self.data_buffer = deque(maxlen=buffer_size)
        
        # Drift history
        self.drift_history = deque(maxlen=100)  # Keep last 100 drift checks
        
        logger.info("drift_detector_initialized", 
                   reference_samples=len(self.reference_data),
                   features=len(feature_order),
                   buffer_size=buffer_size)
    
    def add_sample(self, features: Dict[str, float]) -> None:
        """
        Add a single sample to the drift detection buffer.
        
        Args:
            features: Feature dictionary for a single URL
        """
        self.data_buffer.append(features)
        
        # Check if buffer is full and run drift detection
        if len(self.data_buffer) >= self.buffer_size:
            self.check_drift()
    
    def add_batch(self, features_list: List[Dict[str, float]]) -> None:
        """
        Add multiple samples to the drift detection buffer.
        
        Args:
            features_list: List of feature dictionaries
        """
        for features in features_list:
            self.data_buffer.append(features)
        
        # Check if buffer is full and run drift detection
        if len(self.data_buffer) >= self.buffer_size:
            self.check_drift()
    
    def check_drift(self, threshold: float = 0.5) -> Dict:
        """
        Check for drift in buffered data compared to reference.
        
        Args:
            threshold: Drift threshold (default 0.5)
            
        Returns:
            dict: Drift detection results
        """
        if len(self.data_buffer) < 100:  # Need minimum samples
            logger.warning("insufficient_data_for_drift", samples=len(self.data_buffer))
            return {
                "drift_detected": False,
                "drift_score": 0.0,
                "threshold": threshold,
                "reason": "Insufficient data for drift analysis"
            }
        
        # Convert buffer to DataFrame
        current_data = pd.DataFrame(list(self.data_buffer))
        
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
        
        result = {
            "drift_detected": drift_detected,
            "drift_score": drift_score,
            "threshold": threshold,
            "feature_drift": feature_drift,
            "samples_analyzed": len(current_data),
            "timestamp": pd.Timestamp.now().isoformat()
        }
        
        # Add to history
        self.drift_history.append(result)
        
        # Log drift detection
        if drift_detected:
            logger.warning("drift_detected", 
                          drift_score=drift_score,
                          samples=len(current_data),
                          drifting_features=[f for f, d in feature_drift.items() if d["drift_detected"]])
        else:
            logger.info("drift_check_complete", 
                        drift_score=drift_score,
                        samples=len(current_data))
        
        # Clear buffer after analysis
        self.data_buffer.clear()
        
        return result
    
    def get_drift_summary(self) -> Dict:
        """
        Get summary of recent drift checks.
        
        Returns:
            dict: Drift summary statistics
        """
        if not self.drift_history:
            return {
                "total_checks": 0,
                "drift_detected_count": 0,
                "avg_drift_score": 0.0,
                "last_drift_score": 0.0
            }
        
        drift_scores = [check["drift_score"] for check in self.drift_history]
        drift_detected_count = sum(1 for check in self.drift_history if check["drift_detected"])
        
        return {
            "total_checks": len(self.drift_history),
            "drift_detected_count": drift_detected_count,
            "avg_drift_score": np.mean(drift_scores),
            "max_drift_score": np.max(drift_scores),
            "min_drift_score": np.min(drift_scores),
            "last_drift_score": drift_scores[-1],
            "last_check_time": self.drift_history[-1]["timestamp"]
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
        
        logger.info("drift_report_saved", path=output_path)


# Global drift detector instance
_drift_detector: Optional[DriftDetector] = None


def get_drift_detector() -> DriftDetector:
    """Get or create the global drift detector instance."""
    global _drift_detector
    
    if _drift_detector is None:
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        DATASET_PATH = PROJECT_ROOT / "dataset" / "processed" / "master_dataset.csv"
        FEATURE_ORDER_PATH = PROJECT_ROOT / "model" / "feature_order.json"
        
        if DATASET_PATH.exists() and FEATURE_ORDER_PATH.exists():
            _drift_detector = DriftDetector(str(DATASET_PATH), str(FEATURE_ORDER_PATH))
        else:
            logger.warning("drift_detector_files_not_found", 
                         dataset_path=str(DATASET_PATH),
                         feature_order_path=str(FEATURE_ORDER_PATH))
            # Create a dummy detector that won't break the system
            _drift_detector = None
    
    return _drift_detector


def initialize_drift_detection(reference_data_path: str, feature_order_path: str) -> DriftDetector:
    """
    Initialize drift detection with custom paths.
    
    Args:
        reference_data_path: Path to training dataset
        feature_order_path: Path to feature order JSON
        
    Returns:
        DriftDetector instance
    """
    global _drift_detector
    _drift_detector = DriftDetector(reference_data_path, feature_order_path)
    return _drift_detector


def simulate_drift_detection():
    """Simulate drift detection with sample data."""
    PROJECT_ROOT = Path(__file__).parent.parent.parent
    DATASET_PATH = PROJECT_ROOT / "dataset" / "processed" / "master_dataset.csv"
    FEATURE_ORDER_PATH = PROJECT_ROOT / "model" / "feature_order.json"
    
    if not DATASET_PATH.exists() or not FEATURE_ORDER_PATH.exists():
        logger.error("required_files_not_found")
        return None
    
    # Initialize drift detector
    detector = DriftDetector(str(DATASET_PATH), str(FEATURE_ORDER_PATH))
    
    # Simulate current data (sample from reference)
    current_data = detector.reference_data.sample(n=1000, random_state=42)
    
    # Add samples to buffer
    for _, row in current_data.iterrows():
        detector.add_sample(row.to_dict())
    
    # Detect drift
    drift_results = detector.check_drift()
    
    print("\nDrift Detection Results:")
    print(f"Drift Detected: {drift_results['drift_detected']}")
    print(f"Drift Score: {drift_results['drift_score']:.4f}")
    print(f"Threshold: {drift_results['threshold']}")
    print(f"Samples Analyzed: {drift_results['samples_analyzed']}")
    
    print("\nFeature-Level Drift:")
    for feature, info in drift_results['feature_drift'].items():
        if info['drift_detected']:
            print(f"  {feature}: {info['drift_score']:.4f} (DRIFT)")
    
    # Get summary
    summary = detector.get_drift_summary()
    print("\nDrift Summary:")
    print(f"Total Checks: {summary['total_checks']}")
    print(f"Drift Detected Count: {summary['drift_detected_count']}")
    print(f"Average Drift Score: {summary['avg_drift_score']:.4f}")
    
    # Save report
    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    
    report_path = results_dir / "drift_report.json"
    detector.save_drift_report(drift_results, str(report_path))
    
    return drift_results


if __name__ == "__main__":
    simulate_drift_detection()
