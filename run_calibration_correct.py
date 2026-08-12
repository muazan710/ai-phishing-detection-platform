"""
Run calibration check on the production model using pre-computed features.
This script uses the existing features from master_dataset.csv - NO network calls.
"""

import pandas as pd
import numpy as np
import joblib
import json
from pathlib import Path
import time

from sklearn.calibration import calibration_curve
from sklearn.metrics import brier_score_loss, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression

start_time = time.time()

print("=" * 80)
print("STEP 1: LOADING MODEL AND DATA")
print("=" * 80)

MODEL_DIR = Path("model")
DATA_DIR = Path("dataset/processed")

# Load model
model = joblib.load(MODEL_DIR / "adversarial_model.joblib")

with open(MODEL_DIR / "adversarial_feature_order.json") as f:
    feature_order = json.load(f)["feature_order"]

with open(MODEL_DIR / "adversarial_model_metadata.json") as f:
    metadata = json.load(f)

print(f"Model type: {type(model).__name__}")
print(f"Number of features: {len(feature_order)}")
print(f"Training date: {metadata.get('training_date', 'unknown')}")

# Load pre-computed dataset
print(f"\nLoading pre-computed dataset from {DATA_DIR / 'master_dataset.csv'}...")
df = pd.read_csv(DATA_DIR / "master_dataset.csv", low_memory=False)
print(f"Dataset shape: {df.shape}")
print(f"Label distribution: {df['label'].value_counts()}")

print("\n" + "=" * 80)
print("STEP 2: SELECTING 20 FEATURES FROM PRE-COMPUTED DATASET")
print("=" * 80)

print(f"Model expects these {len(feature_order)} features:")
print(feature_order)

# Check which features are available
available_features = df.columns.tolist()
missing = [c for c in feature_order if c not in available_features]

if missing:
    raise ValueError(f"master_dataset.csv is missing columns needed by the model: {missing}")

print(f"\nAll {len(feature_order)} features found in dataset")

# Select only the 20 features in the correct order
X = df[feature_order].fillna(0).values
y = df["label"].values

print(f"X shape: {X.shape}")
print(f"y shape: {y.shape}")

print("\n" + "=" * 80)
print("STEP 3: SAMPLING FOR CALIBRATION")
print("=" * 80)

# Use a reasonable sample size for calibration
SAMPLE_SIZE = min(10000, len(X))
print(f"Sampling {SAMPLE_SIZE} rows for calibration testing...")

# Sample from dataset
indices = np.random.choice(len(X), SAMPLE_SIZE, replace=False)
X_sample = X[indices]
y_sample = y[indices]

# Split into calibration and test sets
X_cal, X_test, y_cal, y_test = train_test_split(
    X_sample, y_sample, test_size=0.5, stratify=y_sample, random_state=42
)

print(f"Calibration set: {len(X_cal)} samples")
print(f"Test set: {len(X_test)} samples")

print("\n" + "=" * 80)
print("STEP 4: UNCALIBRATED MODEL PERFORMANCE")
print("=" * 80)

y_proba_uncalibrated = model.predict_proba(X_test)[:, 1]
brier_uncalibrated = brier_score_loss(y_test, y_proba_uncalibrated)
roc_auc_uncalibrated = roc_auc_score(y_test, y_proba_uncalibrated)

print(f"Uncalibrated Brier Score: {brier_uncalibrated:.4f}")
print(f"Uncalibrated ROC-AUC: {roc_auc_uncalibrated:.4f}")

if brier_uncalibrated > 0.2:
    print("Model appears POORLY CALIBRATED (Brier > 0.2)")
elif brier_uncalibrated > 0.1:
    print("Model shows MODERATE calibration issues")
else:
    print("Model appears reasonably well calibrated")

print("\n" + "=" * 80)
print("STEP 5: CALIBRATION CURVE VALUES")
print("=" * 80)

prob_true, prob_pred = calibration_curve(y_test, y_proba_uncalibrated, n_bins=10)
print("Calibration Curve (Predicted Probability vs Actual Observed Frequency):")
print("Bin | Predicted | Observed")
print("-" * 40)
for i in range(len(prob_pred)):
    print(f"{i+1:3d} | {prob_pred[i]:.3f}     | {prob_true[i]:.3f}")

print("\n" + "=" * 80)
print("STEP 6: APPLYING PLATT SCALING (SIGMOID CALIBRATION)")
print("=" * 80)

print("Applying Platt Scaling (sigmoid calibration)...")

# Platt scaling: fit logistic regression on model's predictions
y_pred_cal = model.predict_proba(X_cal)[:, 1]
# Reshape for sklearn
y_pred_cal_reshaped = y_pred_cal.reshape(-1, 1)

# Fit logistic regression (Platt scaling)
platt_scaler = LogisticRegression()
platt_scaler.fit(y_pred_cal_reshaped, y_cal)

# Apply calibration to test set
y_pred_test = model.predict_proba(X_test)[:, 1].reshape(-1, 1)
y_proba_sigmoid = platt_scaler.predict_proba(y_pred_test)[:, 1]
brier_sigmoid = brier_score_loss(y_test, y_proba_sigmoid)
roc_auc_sigmoid = roc_auc_score(y_test, y_proba_sigmoid)

print(f"Platt Scaling Brier Score: {brier_sigmoid:.4f}")
print(f"Platt Scaling ROC-AUC: {roc_auc_sigmoid:.4f}")
print(f"Brier improvement: {brier_uncalibrated - brier_sigmoid:.4f}")

print("\n" + "=" * 80)
print("STEP 7: APPLYING ISOTONIC REGRESSION")
print("=" * 80)

print("Applying Isotonic Regression...")

# Isotonic regression
y_pred_cal = model.predict_proba(X_cal)[:, 1]
isotonic_scaler = IsotonicRegression(out_of_bounds='clip')
isotonic_scaler.fit(y_pred_cal, y_cal)

# Apply calibration to test set
y_pred_test = model.predict_proba(X_test)[:, 1]
y_proba_isotonic = isotonic_scaler.transform(y_pred_test)
brier_isotonic = brier_score_loss(y_test, y_proba_isotonic)
roc_auc_isotonic = roc_auc_score(y_test, y_proba_isotonic)

print(f"Isotonic Regression Brier Score: {brier_isotonic:.4f}")
print(f"Isotonic Regression ROC-AUC: {roc_auc_isotonic:.4f}")
print(f"Brier improvement: {brier_uncalibrated - brier_isotonic:.4f}")

print("\n" + "=" * 80)
print("STEP 8: CALIBRATION COMPARISON")
print("=" * 80)

comparison = pd.DataFrame({
    'Method': ['Uncalibrated', 'Platt Scaling', 'Isotonic Regression'],
    'Brier Score': [brier_uncalibrated, brier_sigmoid, brier_isotonic],
    'ROC-AUC': [roc_auc_uncalibrated, roc_auc_sigmoid, roc_auc_isotonic],
    'Brier Improvement': [0, brier_uncalibrated - brier_sigmoid, brier_uncalibrated - brier_isotonic]
})

print("\n=== Calibration Comparison ===")
print(comparison.to_string(index=False))

best_method = comparison.loc[comparison['Brier Score'].idxmin(), 'Method']
print(f"\nBest calibration method: {best_method}")

print("\n" + "=" * 80)
print("STEP 9: CALIBRATED CALIBRATION CURVE")
print("=" * 80)

if best_method == 'Platt Scaling':
    calibration_method = 'sigmoid'
    y_proba_best = y_proba_sigmoid
    best_scaler = platt_scaler
elif best_method == 'Isotonic Regression':
    calibration_method = 'isotonic'
    y_proba_best = y_proba_isotonic
    best_scaler = isotonic_scaler
else:
    best_calibrated = model
    calibration_method = 'none'
    y_proba_best = y_proba_uncalibrated
    best_scaler = None

if calibration_method != 'none':
    prob_true_cal, prob_pred_cal = calibration_curve(y_test, y_proba_best, n_bins=10)
    print("Calibrated Calibration Curve (Predicted Probability vs Actual Observed Frequency):")
    print("Bin | Predicted | Observed")
    print("-" * 40)
    for i in range(len(prob_pred_cal)):
        print(f"{i+1:3d} | {prob_pred_cal[i]:.3f}     | {prob_true_cal[i]:.3f}")

print("\n" + "=" * 80)
print("STEP 10: SAVING CALIBRATION ARTIFACTS")
print("=" * 80)

if calibration_method != 'none':
    # Save the scaler separately
    import joblib
    scaler_path = MODEL_DIR / f"calibration_scaler_{calibration_method}.joblib"
    joblib.dump(best_scaler, scaler_path)
    print(f"Calibration scaler saved to: {scaler_path}")
    
    metadata['calibration'] = {
        'method': calibration_method,
        'scaler_file': f"calibration_scaler_{calibration_method}.joblib",
        'brier_score_uncalibrated': brier_uncalibrated,
        'brier_score_calibrated': comparison.loc[comparison['Method'] == best_method, 'Brier Score'].values[0],
        'brier_improvement': comparison.loc[comparison['Method'] == best_method, 'Brier Improvement'].values[0],
        'calibration_date': pd.Timestamp.now().isoformat(),
        'note': 'Calibration applied as post-processing step. Use scaler to transform model predictions at inference time.'
    }
    
    with open(MODEL_DIR / "adversarial_model_metadata.json", 'w') as f:
        json.dump(metadata, f, indent=2)
    
    print("Metadata updated with calibration information")
    print("IMPORTANT: At inference time, apply the scaler to model.predict_proba()[:, 1]")
else:
    print("Model already well calibrated, no calibration needed")

elapsed_time = time.time() - start_time
print("\n" + "=" * 80)
print("CALIBRATION CHECK COMPLETE")
print("=" * 80)
print(f"Total execution time: {elapsed_time:.2f} seconds")
print("NO network calls made - used pre-computed features only")
