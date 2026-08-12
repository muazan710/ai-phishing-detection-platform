"""
Run Optuna hyperparameter tuning for RandomForest using pre-computed features.
This script uses the existing features from master_dataset.csv - NO network calls.
"""

import pandas as pd
import numpy as np
import joblib
import json
from pathlib import Path
import time

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, roc_auc_score
import optuna

start_time = time.time()

print("=" * 80)
print("STEP 1: LOADING DATA")
print("=" * 80)

DATA_DIR = Path("dataset/processed")

# Load pre-computed dataset
print(f"Loading pre-computed dataset from {DATA_DIR / 'master_dataset.csv'}...")
df = pd.read_csv(DATA_DIR / "master_dataset.csv", low_memory=False)
print(f"Dataset shape: {df.shape}")

# Load feature order
with open("model/adversarial_feature_order.json") as f:
    feature_order = json.load(f)["feature_order"]

print(f"Using {len(feature_order)} features")

# Select features
X = df[feature_order].fillna(0).values
y = df["label"].values

print(f"X shape: {X.shape}")
print(f"y shape: {y.shape}")

print("\n" + "=" * 80)
print("STEP 2: SAMPLING FOR TUNING")
print("=" * 80)

# Use a reasonable sample for tuning (full dataset is too large for many trials)
SAMPLE_SIZE = min(50000, len(X))
print(f"Sampling {SAMPLE_SIZE} rows for hyperparameter tuning...")

indices = np.random.choice(len(X), SAMPLE_SIZE, replace=False)
X_sample = X[indices]
y_sample = y[indices]

# Split into train/validation
X_train, X_val, y_train, y_val = train_test_split(
    X_sample, y_sample, test_size=0.2, stratify=y_sample, random_state=42
)

print(f"Training set: {len(X_train)} samples")
print(f"Validation set: {len(X_val)} samples")

print("\n" + "=" * 80)
print("STEP 3: OPTUNA HYPERPARAMETER TUNING")
print("=" * 80)

N_TRIALS = 30  # Number of Optuna trials
print(f"Running {N_TRIALS} trials of Optuna optimization...")

def objective(trial):
    """Objective function for Optuna optimization."""
    
    # Define hyperparameter search space
    n_estimators = trial.suggest_int('n_estimators', 50, 300)
    max_depth = trial.suggest_int('max_depth', 5, 30)
    min_samples_split = trial.suggest_int('min_samples_split', 2, 20)
    min_samples_leaf = trial.suggest_int('min_samples_leaf', 1, 10)
    max_features = trial.suggest_categorical('max_features', ['sqrt', 'log2', None])
    
    # Create and train model
    model = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_split=min_samples_split,
        min_samples_leaf=min_samples_leaf,
        max_features=max_features,
        n_jobs=-1,
        random_state=42
    )
    
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_val)
    y_proba = model.predict_proba(X_val)[:, 1]
    
    accuracy = accuracy_score(y_val, y_pred)
    roc_auc = roc_auc_score(y_val, y_proba)
    
    # Optimize for ROC-AUC
    return roc_auc

# Create study
study = optuna.create_study(direction='maximize', study_name='random_forest_phishing')

print("Starting optimization...")
study.optimize(objective, n_trials=N_TRIALS, show_progress_bar=True)

print("\n" + "=" * 80)
print("STEP 4: OPTUNA RESULTS")
print("=" * 80)

print(f"Best trial: {study.best_trial.number}")
print(f"Best ROC-AUC: {study.best_value:.4f}")
print("\nBest hyperparameters:")
for key, value in study.best_params.items():
    print(f"  {key}: {value}")

print("\n" + "=" * 80)
print("STEP 5: COMPARISON WITH CURRENT MODEL")
print("=" * 80)

# Load current model metadata
with open("model/adversarial_model_metadata.json") as f:
    current_metadata = json.load(f)

print("Current model parameters:")
print(f"  Model: {current_metadata.get('model', 'Unknown')}")
print(f"  Training date: {current_metadata.get('training_date', 'Unknown')}")

# Train a model with best Optuna parameters on full sample
print("\nTraining model with Optuna best parameters...")
best_model = RandomForestClassifier(
    n_estimators=study.best_params['n_estimators'],
    max_depth=study.best_params['max_depth'],
    min_samples_split=study.best_params['min_samples_split'],
    min_samples_leaf=study.best_params['min_samples_leaf'],
    max_features=study.best_params['max_features'],
    n_jobs=-1,
    random_state=42
)

best_model.fit(X_train, y_train)

# Evaluate on validation set
y_pred_best = best_model.predict(X_val)
y_proba_best = best_model.predict_proba(X_val)[:, 1]
accuracy_best = accuracy_score(y_val, y_pred_best)
roc_auc_best = roc_auc_score(y_val, y_proba_best)

print(f"\nOptuna-tuned model performance:")
print(f"  Accuracy: {accuracy_best:.4f}")
print(f"  ROC-AUC: {roc_auc_best:.4f}")

# Load current model and compare
current_model = joblib.load("model/adversarial_model.joblib")
y_pred_current = current_model.predict(X_val)
y_proba_current = current_model.predict_proba(X_val)[:, 1]
accuracy_current = accuracy_score(y_val, y_pred_current)
roc_auc_current = roc_auc_score(y_val, y_proba_current)

print(f"\nCurrent model performance:")
print(f"  Accuracy: {accuracy_current:.4f}")
print(f"  ROC-AUC: {roc_auc_current:.4f}")

print(f"\nImprovement:")
print(f"  Accuracy: {accuracy_best - accuracy_current:+.4f}")
print(f"  ROC-AUC: {roc_auc_best - roc_auc_current:+.4f}")

print("\n" + "=" * 80)
print("STEP 6: SAVING OPTUNA RESULTS")
print("=" * 80)

# Save Optuna study
import joblib
joblib.dump(study, "model/optuna_study.joblib")
print("Optuna study saved to: model/optuna_study.joblib")

# Save best model
best_model_path = "model/optuna_best_model.joblib"
joblib.dump(best_model, best_model_path)
print(f"Best model saved to: {best_model_path}")

# Save results
optuna_results = {
    'best_trial': study.best_trial.number,
    'best_value': float(study.best_value),
    'best_params': study.best_params,
    'n_trials': N_TRIALS,
    'optimization_time_seconds': time.time() - start_time,
    'comparison': {
        'optuna_accuracy': float(accuracy_best),
        'optuna_roc_auc': float(roc_auc_best),
        'current_accuracy': float(accuracy_current),
        'current_roc_auc': float(roc_auc_current),
        'accuracy_improvement': float(accuracy_best - accuracy_current),
        'roc_auc_improvement': float(roc_auc_best - roc_auc_current)
    }
}

with open("model/optuna_results.json", 'w') as f:
    json.dump(optuna_results, f, indent=2)

print("Optuna results saved to: model/optuna_results.json")

elapsed_time = time.time() - start_time
print("\n" + "=" * 80)
print("OPTUNA TUNING COMPLETE")
print("=" * 80)
print(f"Total execution time: {elapsed_time:.2f} seconds")
print(f"Trials completed: {N_TRIALS}")
print("NO network calls made - used pre-computed features only")
