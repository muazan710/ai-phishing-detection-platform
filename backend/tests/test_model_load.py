import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.prediction_service import model, FEATURE_ORDER, MODEL_METADATA
print(f'Model loaded: {type(model).__name__}')
print(f'Features: {len(FEATURE_ORDER)}')
print(f'Model type: {MODEL_METADATA.get("model_type", "unknown")}')
