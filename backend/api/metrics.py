"""
Prometheus Metrics Endpoint
---------------------------
Provides metrics in Prometheus format for monitoring and drift detection.
Tracks prediction latency, class distribution, confidence distribution, and drift metrics.
"""

from fastapi import APIRouter
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from fastapi.responses import Response
from typing import Dict
import time

router = APIRouter(prefix="/metrics", tags=["Metrics"])

# Define metrics
prediction_requests_total = Counter(
    'prediction_requests_total',
    'Total number of prediction requests',
    ['status']  # status: success, error
)

prediction_duration_seconds = Histogram(
    'prediction_duration_seconds',
    'Prediction request duration in seconds',
    buckets=[0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0]
)

adversarial_detection_total = Counter(
    'adversarial_detection_total',
    'Total number of adversarial patterns detected',
    ['attack_type']  # attack_type: character_substitution, homoglyph, etc.
)

model_confidence = Histogram(
    'model_confidence',
    'Model prediction confidence scores',
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
)

api_rate_limit_hits = Counter(
    'api_rate_limit_hits',
    'Total number of rate limit hits'
)

# Class distribution metrics
class_predictions_total = Counter(
    'class_predictions_total',
    'Total number of predictions by class',
    ['prediction']  # prediction: safe, phishing
)

class_predictions_phishing = Counter(
    'class_predictions_phishing',
    'Number of phishing predictions',
    ['risk_level']  # risk_level: safe, low_risk, suspicious, high_risk
)

# Drift detection metrics
class_distribution_drift = Gauge(
    'class_distribution_drift',
    'Class distribution drift score (0-1, higher indicates more drift)'
)

confidence_distribution_drift = Gauge(
    'confidence_distribution_drift',
    'Confidence distribution drift score (0-1, higher indicates more drift)'
)

feature_drift_score = Gauge(
    'feature_drift_score',
    'Feature drift score (0-1, higher indicates more drift)'
)

# Additional observability metrics
active_users_total = Gauge(
    'active_users_total',
    'Number of active users in the last 5 minutes'
)

agent_tool_calls_total = Counter(
    'agent_tool_calls_total',
    'Total number of agent tool calls',
    ['tool_name']  # tool_name: whois_lookup, virustotal_check, etc.
)

threat_intel_queries_total = Counter(
    'threat_intel_queries_total',
    'Total number of threat intelligence queries',
    ['source']  # source: openphish, mitre_attack, incident_writeup
)

rag_faithfulness_score = Gauge(
    'rag_faithfulness_score',
    'RAG faithfulness score (0-1, higher is better)'
)

rag_context_relevance_score = Gauge(
    'rag_context_relevance_score',
    'RAG context relevance score (0-1, higher is better)'
)

# Drift tracking variables
_class_distribution_history: Dict[str, float] = {"safe": 0.5, "phishing": 0.5}
_confidence_distribution_history: Dict[str, int] = {str(i): 0 for i in range(10)}  # 0.0-0.1, 0.1-0.2, etc.


@router.get("/")
async def metrics():
    """Return Prometheus metrics."""
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )


# Helper functions to record metrics
def record_prediction_request(status: str):
    """Record a prediction request."""
    prediction_requests_total.labels(status=status).inc()


def record_prediction_duration(duration: float):
    """Record prediction duration."""
    prediction_duration_seconds.observe(duration)


def record_adversarial_detection(attack_type: str):
    """Record adversarial pattern detection."""
    adversarial_detection_total.labels(attack_type=attack_type).inc()


def record_model_confidence(confidence: float):
    """Record model confidence."""
    model_confidence.observe(confidence)


def record_rate_limit_hit():
    """Record rate limit hit."""
    api_rate_limit_hits.inc()


def record_class_prediction(prediction: str):
    """Record class prediction (safe or phishing)."""
    class_predictions_total.labels(prediction=prediction).inc()


def record_phishing_prediction(risk_level: str):
    """Record phishing prediction with risk level."""
    class_predictions_phishing.labels(risk_level=risk_level).inc()


def record_agent_tool_call(tool_name: str):
    """Record agent tool call."""
    agent_tool_calls_total.labels(tool_name=tool_name).inc()


def record_threat_intel_query(source: str):
    """Record threat intelligence query."""
    threat_intel_queries_total.labels(source=source).inc()


def update_active_users(count: int):
    """Update active users count."""
    active_users_total.set(count)


def update_rag_faithfulness(score: float):
    """Update RAG faithfulness score."""
    rag_faithfulness_score.set(score)


def update_rag_context_relevance(score: float):
    """Update RAG context relevance score."""
    rag_context_relevance_score.set(score)


def calculate_class_distribution_drift(current_distribution: Dict[str, float]) -> float:
    """
    Calculate class distribution drift using KL divergence.
    
    Args:
        current_distribution: Current class distribution {"safe": 0.6, "phishing": 0.4}
        
    Returns:
        Drift score (0-1, higher indicates more drift)
    """
    global _class_distribution_history
    
    # Calculate KL divergence
    drift = 0.0
    for class_name in current_distribution:
        p = current_distribution[class_name]
        q = _class_distribution_history.get(class_name, 0.5)
        
        # Avoid division by zero
        if p > 0 and q > 0:
            drift += p * (p / q)
    
    # Update history
    _class_distribution_history = current_distribution.copy()
    
    # Normalize to 0-1 range
    drift_score = min(drift / 2.0, 1.0)  # KL divergence can be up to 2 for binary classification
    
    class_distribution_drift.set(drift_score)
    
    return drift_score


def calculate_confidence_distribution_drift(current_confidence: float) -> float:
    """
    Calculate confidence distribution drift.
    
    Args:
        current_confidence: Current confidence score (0-1)
        
    Returns:
        Drift score (0-1, higher indicates more drift)
    """
    global _confidence_distribution_history
    
    # Update confidence bucket
    bucket_index = min(int(current_confidence * 10), 9)
    bucket_key = str(bucket_index)
    
    _confidence_distribution_history[bucket_key] = _confidence_distribution_history.get(bucket_key, 0) + 1
    
    # Simple drift calculation based on bucket distribution change
    total_predictions = sum(_confidence_distribution_history.values())
    
    if total_predictions > 100:  # Only calculate after enough samples
        # Calculate current distribution
        current_dist = {k: v / total_predictions for k, v in _confidence_distribution_history.items()}
        
        # Calculate drift (simplified)
        drift = 0.0
        for bucket in range(10):
            bucket_key = str(bucket)
            current = current_dist.get(bucket_key, 0)
            expected = 0.1  # Expected uniform distribution
            drift += abs(current - expected)
        
        drift_score = min(drift / 2.0, 1.0)
        confidence_distribution_drift.set(drift_score)
        
        return drift_score
    
    return 0.0


def update_feature_drift_score(score: float):
    """Update feature drift score."""
    feature_drift_score.set(score)


def get_drift_metrics() -> Dict[str, float]:
    """Get current drift metrics."""
    return {
        "class_distribution_drift": class_distribution_drift._value.get(),
        "confidence_distribution_drift": confidence_distribution_drift._value.get(),
        "feature_drift_score": feature_drift_score._value.get(),
    }
