"""
Phase 7: Data Drift Detection with Evidently
--------------------------------------------
Detects when phishing patterns change over time by comparing
incoming URL feature distributions against training data.

Phishing patterns change monthly - a static model degrades silently.
Drift detection alerts us when retraining is needed.
"""

import os
from typing import Dict, List
import pandas as pd
import structlog
from datetime import datetime

try:
    from evidently.report import Report
    from evidently.metric_preset import DataDriftPreset
    from evidently.ui.workspace import Workspace
    EVIDENTLY_AVAILABLE = True
except ImportError:
    EVIDENTLY_AVAILABLE = False
    print("[drift_detection] Evidently not installed. Install with: pip install evidently")

from services.feature_extractor import build_feature_vector

logger = structlog.get_logger()


class DriftDetector:
    """Detect data drift in URL features."""
    
    def __init__(self, reference_data_path: str = None):
        self.reference_data = None
        self.workspace = None
        
        if EVIDENTLY_AVAILABLE:
            self._initialize_workspace()
        
        if reference_data_path and os.path.exists(reference_data_path):
            self.load_reference_data(reference_data_path)
    
    def _initialize_workspace(self):
        """Initialize Evidently workspace."""
        try:
            self.workspace = Workspace("evidently_workspace")
            logger.info("evidently_workspace_initialized")
        except Exception as e:
            logger.error("evidently_workspace_init_failed", error=str(e))
    
    def load_reference_data(self, path: str):
        """Load reference (training) data."""
        try:
            self.reference_data = pd.read_csv(path)
            logger.info("reference_data_loaded", path=path, rows=len(self.reference_data))
        except Exception as e:
            logger.error("reference_data_load_failed", error=str(e))
    
    def create_reference_data(self, urls: List[str], labels: List[int]):
        """Create reference data from URLs."""
        logger.info("creating_reference_data", count=len(urls))
        
        # Load feature order
        import json
        with open('../model/feature_order.json') as f:
            feature_order = json.load(f)['feature_order']
        
        # Extract features
        features = []
        for url in urls:
            feature_vector, _ = build_feature_vector(url, feature_order)
            features.append(feature_vector)
        
        # Create DataFrame
        df = pd.DataFrame(features, columns=feature_order)
        df['label'] = labels
        
        self.reference_data = df
        
        # Save for future use
        df.to_csv('reference_data.csv', index=False)
        logger.info("reference_data_saved", path='reference_data.csv')
        
        return df
    
    def detect_drift(self, current_urls: List[str]) -> Dict:
        """Detect drift in current URLs compared to reference."""
        if not EVIDENTLY_AVAILABLE:
            return {"error": "Evidently not installed"}
        
        if self.reference_data is None:
            return {"error": "No reference data loaded"}
        
        logger.info("detecting_drift", current_count=len(current_urls))
        
        try:
            # Extract features from current URLs
            import json
            with open('../model/feature_order.json') as f:
                feature_order = json.load(f)['feature_order']
            
            current_features = []
            for url in current_urls:
                feature_vector, _ = build_feature_vector(url, feature_order)
                current_features.append(feature_vector)
            
            current_data = pd.DataFrame(current_features, columns=feature_order)
            
            # Create drift report
            drift_report = Report(metrics=[DataDriftPreset()])
            drift_report.run(reference_data=self.reference_data, current_data=current_data)
            
            # Get drift metrics
            drift_score = drift_report.as_dict()['metrics'][0]['result']['dataset_drift']
            drift_share = drift_report.as_dict()['metrics'][0]['result']['share_of_drifted_columns']
            
            logger.info(
                "drift_detection_complete",
                drift_detected=drift_score,
                drift_share=drift_share
            )
            
            return {
                "drift_detected": drift_score,
                "drift_share": drift_share,
                "timestamp": datetime.now().isoformat(),
                "current_count": len(current_urls),
            }
            
        except Exception as e:
            logger.error("drift_detection_failed", error=str(e))
            return {"error": str(e)}
    
    def generate_drift_report(self, current_urls: List[str], output_path: str = "drift_report.html"):
        """Generate HTML drift report."""
        if not EVIDENTLY_AVAILABLE:
            logger.warning("evidently_not_available")
            return None
        
        try:
            # Extract features
            import json
            with open('../model/feature_order.json') as f:
                feature_order = json.load(f)['feature_order']
            
            current_features = []
            for url in current_urls:
                feature_vector, _ = build_feature_vector(url, feature_order)
                current_features.append(feature_vector)
            
            current_data = pd.DataFrame(current_features, columns=feature_order)
            
            # Generate report
            drift_report = Report(metrics=[DataDriftPreset()])
            drift_report.run(reference_data=self.reference_data, current_data=current_data)
            
            # Save HTML
            drift_report.save_html(output_path)
            logger.info("drift_report_saved", path=output_path)
            
            return output_path
            
        except Exception as e:
            logger.error("drift_report_generation_failed", error=str(e))
            return None


def create_incident_scenario() -> str:
    """Generate written incident scenario for Phase 7 deliverable."""
    scenario = """
# Incident Scenario: Phishing Pattern Shift Detection

## Scenario
It's 3 months from now. A new phishing campaign emerges using a novel technique:
- Attackers start using legitimate-looking subdomains (e.g., `secure-login.example.com`)
- They use valid SSL certificates (Let's Encrypt)
- Domain ages are now 30+ days (not newly registered)
- URL structures mimic legitimate sites more closely

## Detection
Our drift detection system would alert us because:

1. **Feature Distribution Shift**: The `subdomain_count` feature distribution changes
   - Training data: 80% of phishing URLs have 0-1 subdomains
   - Current data: 60% have 2-3 subdomains (new pattern)

2. **Domain Age Shift**: The `domain_age_days` distribution shifts
   - Training data: 70% of phishing domains are <30 days old
   - Current data: Only 40% are <30 days (attackers aging domains)

3. **SSL Certificate Shift**: The `has_https` feature changes
   - Training data: 30% of phishing URLs use HTTPS
   - Current data: 70% use HTTPS (new pattern)

## System Response
When drift is detected (drift_score > 0.5):

1. **Alert**: Prometheus alert fires to Slack/email
2. **Metrics**: Grafana dashboard shows drift metrics in red
3. **Action**: CI/CD pipeline automatically runs adversarial test suite
4. **Decision**: If detection rate drops below 85%, trigger retraining
5. **Retraining**: New data ingested, model retrained with Optuna
6. **Validation**: New model passes adversarial tests before deployment

## Without Drift Detection
- Model accuracy silently degrades from 95% → 70%
- Users receive false negatives (phishing sites marked as safe)
- Security breach occurs before anyone notices
- Reputation damage, potential liability

## With Drift Detection
- Alert fires within 24 hours of pattern shift
- Model retrained within 48 hours
- Accuracy maintained at 90%+
- Proactive security posture maintained
"""
    return scenario


if __name__ == "__main__":
    # Create sample reference data
    detector = DriftDetector()
    
    # Sample URLs for reference data
    reference_urls = [
        "https://paypal-secure-login.com",
        "http://amazon-update-account.com",
        "https://apple-id-verify.com",
    ]
    reference_labels = [1, 1, 1]  # All phishing
    
    detector.create_reference_data(reference_urls, reference_labels)
    
    # Test drift detection with similar URLs (no drift expected)
    current_urls = [
        "https://paypal-login-secure.com",
        "http://amazon-account-update.com",
    ]
    
    drift_result = detector.detect_drift(current_urls)
    print("Drift Detection Result:", drift_result)
    
    # Generate incident scenario
    scenario = create_incident_scenario()
    with open('incident_scenario.md', 'w') as f:
        f.write(scenario)
    
    print("\nIncident scenario saved to: incident_scenario.md")
