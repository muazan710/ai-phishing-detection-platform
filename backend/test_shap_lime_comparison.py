"""
SHAP vs LIME Comparison Test
----------------------------
Tests both explainability methods on a mix of safe and phishing URLs
to identify cases where they disagree on feature ranking or direction.
"""

import sys
import os
import json
import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, r"c:\Users\moaza\OneDrive\Desktop\url detect version 2\backend")

from services.feature_extractor import build_feature_vector
from explainability.lime_utils import LimeExplainer, format_lime_for_comparison
import shap

# Load model artifacts
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(PROJECT_ROOT, "model")

MODEL_PATH = os.path.join(MODEL_DIR, "final_model.joblib")
FEATURE_ORDER_PATH = os.path.join(MODEL_DIR, "feature_order.json")

print("Loading model artifacts...")
model = joblib.load(MODEL_PATH)
with open(FEATURE_ORDER_PATH) as f:
    FEATURE_ORDER = json.load(f)["feature_order"]

print(f"Model loaded: {type(model).__name__}")
print(f"Features: {len(FEATURE_ORDER)}")

# Initialize SHAP explainer
shap_explainer = shap.TreeExplainer(model)

# Initialize LIME explainer (need background data)
# Load a sample of training data for LIME background
print("Loading training data for LIME background...")
DATASET_PATH = os.path.join(PROJECT_ROOT, "dataset", "processed", "master_dataset.csv")
df = pd.read_csv(DATASET_PATH, nrows=5000)  # Sample for background
X_background = df[FEATURE_ORDER].fillna(0).values

lime_explainer = LimeExplainer(
    training_data=X_background,
    feature_names=FEATURE_ORDER,
    mode="classification"
)

# Test URLs - mix of safe and phishing patterns
TEST_URLS = [
    # Legitimate URLs
    ("https://www.google.com/search?q=test", "safe"),
    ("https://github.com/microsoft/vscode", "safe"),
    ("https://www.amazon.com/dp/B08N5WRWNW", "safe"),
    ("https://stackoverflow.com/questions/12345", "safe"),
    ("https://www.linkedin.com/in/profile", "safe"),
    
    # Phishing-like patterns
    ("http://secure-login-paypal.com/account/verify", "phishing"),
    ("http://apple-id-icloud-support.net/login", "phishing"),
    ("https://netflix-account-update.xyz/secure", "phishing"),
    ("http://bankofamerica-secure-login.com/signin", "phishing"),
    ("http://microsoft-office365-renewal.com/verify", "phishing"),
    
    # Edge cases
    ("http://0.0.0.0.example.com/login", "phishing"),
    ("https://bit.ly/3xyz123", "suspicious"),
    ("http://example.com@evil.com/login", "phishing"),
]

print(f"\nTesting {len(TEST_URLS)} URLs...")
print("=" * 80)

results = []

for url, expected_label in TEST_URLS:
    print(f"\nURL: {url}")
    print(f"Expected: {expected_label}")
    
    try:
        # Extract features
        feature_vector, raw_features = build_feature_vector(url, FEATURE_ORDER)
        X = np.array([feature_vector])
        
        # Get prediction
        prediction = model.predict(X)[0]
        proba = model.predict_proba(X)[0]
        confidence = float(np.max(proba))
        predicted_class_index = list(model.classes_).index(prediction)
        
        print(f"Prediction: {prediction} (confidence: {confidence:.4f})")
        
        # SHAP explanation - use the same pattern as prediction_service.py
        shap_values = shap_explainer.shap_values(X)
        
        # Handle SHAP values shape matching prediction_service.py pattern
        if isinstance(shap_values, list):
            shap_row = shap_values[predicted_class_index][0]
        else:
            shap_row = shap_values[0]
            if shap_row.ndim > 1:
                shap_row = shap_row[:, predicted_class_index]
        
        # Convert to simple list to avoid numpy array issues
        shap_row = [float(v) for v in shap_row]
        
        shap_features = sorted(
            zip(FEATURE_ORDER, shap_row, [raw_features.get(f) for f in FEATURE_ORDER]),
            key=lambda x: abs(x[1]),
            reverse=True
        )[:8]
        
        # LIME explanation
        try:
            lime_result = lime_explainer.explain_instance(
                np.array(feature_vector),
                model.predict_proba,
                num_features=8,
                num_samples=2000
            )
            lime_features = lime_result["lime_features"]
        except Exception as lime_error:
            print(f"  LIME error: {lime_error}")
            import traceback
            traceback.print_exc()
            lime_features = []
        
        # Compare rankings
        shap_top = [f[0] for f in shap_features]
        lime_top = [f["feature"] for f in lime_features]
        
        # Check for ranking disagreements
        disagreements = []
        for i, (shap_feat, lime_feat) in enumerate(zip(shap_top, lime_top)):
            if shap_feat != lime_feat:
                disagreements.append({
                    "rank": i + 1,
                    "shap": shap_feat,
                    "lime": lime_feat
                })
        
        result = {
            "url": url,
            "expected": expected_label,
            "prediction": int(prediction),
            "confidence": confidence,
            "shap_top_features": shap_top,
            "lime_top_features": lime_top,
            "ranking_disagreements": disagreements,
            "has_disagreement": len(disagreements) > 0
        }
        
        results.append(result)
        
        if result["has_disagreement"]:
            print("⚠️  DISAGREEMENT FOUND")
            print(f"   Ranking disagreements: {len(disagreements)}")
            for d in disagreements[:3]:
                print(f"     Rank {d['rank']}: SHAP={d['shap']}, LIME={d['lime']}")
        else:
            print("✓ SHAP and LIME agree on top features")
            
    except Exception as e:
        print(f"❌ Error: {e}")
        results.append({
            "url": url,
            "error": str(e),
            "has_disagreement": False
        })

# Save results
OUTPUT_PATH = os.path.join(PROJECT_ROOT, "results", "shap_lime_comparison.json")
os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)

with open(OUTPUT_PATH, 'w') as f:
    json.dump(results, f, indent=2)

print(f"\n{'=' * 80}")
print(f"Results saved to: {OUTPUT_PATH}")

# Summary
disagreement_count = sum(1 for r in results if r.get("has_disagreement", False))
print(f"\nSummary: {disagreement_count}/{len(results)} URLs had SHAP/LIME disagreements")

if disagreement_count > 0:
    print("\nURLs with disagreements:")
    for r in results:
        if r.get("has_disagreement"):
            print(f"  - {r['url']}")
