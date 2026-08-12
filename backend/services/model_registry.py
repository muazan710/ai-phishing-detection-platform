"""
Model Registry - Shared Model State
------------------------------------
This module loads the model artifacts ONCE at import time and exposes them.
It has NO dependencies on other project modules to avoid circular imports.
"""

import json
import os
import joblib
import shap

# Determine paths
_THIS_DIR = os.path.dirname(__file__)                          # backend/services
_BACKEND_DIR = os.path.dirname(_THIS_DIR)                      # backend
_PROJECT_ROOT = os.path.dirname(_BACKEND_DIR)                  # project_root
MODEL_DIR = os.path.join(_PROJECT_ROOT, "model")

# Use adversarial model trained with real phishing URLs
_MODEL_PATH = os.path.join(MODEL_DIR, "adversarial_model.joblib")
_FEATURE_ORDER_PATH = os.path.join(MODEL_DIR, "adversarial_feature_order.json")
_METADATA_PATH = os.path.join(MODEL_DIR, "adversarial_model_metadata.json")

# Fallback to original model if adversarial model not found
if not os.path.exists(_MODEL_PATH):
    print("Adversarial model not found, falling back to original model")
    _MODEL_PATH = os.path.join(MODEL_DIR, "final_model.joblib")
    _FEATURE_ORDER_PATH = os.path.join(MODEL_DIR, "feature_order.json")
    _METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")

if not os.path.exists(_MODEL_PATH):
    raise RuntimeError(f"final_model.joblib not found at {_MODEL_PATH}. Run Notebook 7 first.")
if not os.path.exists(_FEATURE_ORDER_PATH):
    raise RuntimeError(f"feature_order.json not found at {_FEATURE_ORDER_PATH}. Run Notebook 7 first.")

# Load model artifacts
model = joblib.load(_MODEL_PATH)

with open(_FEATURE_ORDER_PATH) as f:
    FEATURE_ORDER = json.load(f)["feature_order"]

with open(_METADATA_PATH) as f:
    MODEL_METADATA = json.load(f)

# Startup sanity check: model's expected feature count must match feature_order.json
_expected_n = getattr(model, "n_features_in_", None)
if _expected_n is not None and _expected_n != len(FEATURE_ORDER):
    raise RuntimeError(
        f"Model expects {_expected_n} features but feature_order.json has "
        f"{len(FEATURE_ORDER)} entries. These MUST match — check Notebook 7 exports."
    )

# SHAP explainer
explainer = shap.TreeExplainer(model)

# Class labels
CLASS_LABELS = list(model.classes_)

print(f"[model_registry] Loaded {MODEL_METADATA.get('model')} "
      f"with {len(FEATURE_ORDER)} features. Ready.")
