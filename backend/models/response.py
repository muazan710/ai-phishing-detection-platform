from pydantic import BaseModel
from typing import Dict, Any


class PredictionResponse(BaseModel):
    url: str
    prediction: str
    confidence: float
    risk_score: float
    features: Dict[str, Any]
    explanation: Dict[str, Any]