"""
Prometheus Metrics Endpoint
---------------------------
Provides metrics in Prometheus format for monitoring.
"""

from fastapi import APIRouter
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from fastapi.responses import Response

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
    buckets=[0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0]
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
