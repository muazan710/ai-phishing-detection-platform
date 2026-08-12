"""
Set up MLflow tracking and log calibration and Optuna results.
"""

import pandas as pd
import numpy as np
import joblib
import json
from pathlib import Path
import time
import os
import mlflow
import mlflow.sklearn

# Allow file store backend (MLflow 2.x requires this)
os.environ['MLFLOW_ALLOW_FILE_STORE'] = 'true'

print("=" * 80)
print("STEP 1: SETTING UP MLFLOW TRACKING")
print("=" * 80)

# Set MLflow tracking URI to sqlite database (consistent with mlflow ui)
mlflow.set_tracking_uri("sqlite:///mlflow.db")
print(f"MLflow tracking URI: {mlflow.get_tracking_uri()}")

# Create experiment
experiment_name = "phishing_detection_phase2"
try:
    experiment_id = mlflow.create_experiment(experiment_name)
    print(f"Created new experiment: {experiment_name} (ID: {experiment_id})")
except mlflow.exceptions.MlflowException:
    experiment_id = mlflow.get_experiment_by_name(experiment_name).experiment_id
    print(f"Using existing experiment: {experiment_name} (ID: {experiment_id})")

mlflow.set_experiment(experiment_name)

print("\n" + "=" * 80)
print("STEP 2: LOGGING CALIBRATION RESULTS")
print("=" * 80)

# Load calibration results
with open("model/adversarial_model_metadata.json") as f:
    metadata = json.load(f)

if 'calibration' in metadata:
    cal_info = metadata['calibration']
    
    with mlflow.start_run(run_name="calibration_check"):
        mlflow.log_params({
            "calibration_method": cal_info['method'],
            "scaler_file": cal_info['scaler_file']
        })
        mlflow.log_metrics({
            "brier_score_uncalibrated": cal_info['brier_score_uncalibrated'],
            "brier_score_calibrated": cal_info['brier_score_calibrated'],
            "brier_improvement": cal_info['brier_improvement']
        })
        mlflow.log_artifact("model/calibration_scaler_isotonic.joblib")
        
        print(f"Logged calibration run: {mlflow.active_run().info.run_id}")
else:
    print("No calibration results found in metadata")

print("\n" + "=" * 80)
print("STEP 3: LOGGING OPTUNA RESULTS")
print("=" * 80)

# Load Optuna results
try:
    with open("model/optuna_results.json") as f:
        optuna_results = json.load(f)
    
    with mlflow.start_run(run_name="optuna_tuning"):
        mlflow.log_params(optuna_results['best_params'])
        mlflow.log_metrics({
            "best_roc_auc": optuna_results['best_value'],
            "n_trials": optuna_results['n_trials'],
            "optuna_accuracy": optuna_results['comparison']['optuna_accuracy'],
            "optuna_roc_auc": optuna_results['comparison']['optuna_roc_auc'],
            "current_accuracy": optuna_results['comparison']['current_accuracy'],
            "current_roc_auc": optuna_results['comparison']['current_roc_auc'],
            "accuracy_improvement": optuna_results['comparison']['accuracy_improvement'],
            "roc_auc_improvement": optuna_results['comparison']['roc_auc_improvement']
        })
        mlflow.log_artifact("model/optuna_study.joblib")
        mlflow.log_artifact("model/optuna_best_model.joblib")
        
        print(f"Logged Optuna run: {mlflow.active_run().info.run_id}")
except FileNotFoundError:
    print("No Optuna results found")

print("\n" + "=" * 80)
print("STEP 4: LOGGING CURRENT PRODUCTION MODEL")
print("=" * 80)

# Load current model
model = joblib.load("model/adversarial_model.joblib")

with open("model/adversarial_model_metadata.json") as f:
    model_metadata = json.load(f)

# Compute actual performance metrics for production model
print("Computing performance metrics for production model...")

# Load pre-computed dataset
df = pd.read_csv("dataset/processed/master_dataset.csv", low_memory=False)

# Load feature order
with open("model/adversarial_feature_order.json") as f:
    feature_order = json.load(f)["feature_order"]

# Select features
X = df[feature_order].fillna(0).values
y = df["label"].values

# Sample for evaluation
SAMPLE_SIZE = min(10000, len(X))
indices = np.random.choice(len(X), SAMPLE_SIZE, replace=False)
X_sample = X[indices]
y_sample = y[indices]

# Predict
y_pred = model.predict(X_sample)
y_proba = model.predict_proba(X_sample)[:, 1]

# Compute metrics
from sklearn.metrics import accuracy_score, roc_auc_score, brier_score_loss

accuracy = accuracy_score(y_sample, y_pred)
roc_auc = roc_auc_score(y_sample, y_proba)
brier_score = brier_score_loss(y_sample, y_proba)

# Assert metrics are valid
assert not np.isnan(roc_auc), f"ROC-AUC is NaN - check if sample contains both classes"
assert not np.isnan(brier_score), f"Brier score is NaN - check calculation"
assert not np.isnan(accuracy), f"Accuracy is NaN - check calculation"

print(f"Production model metrics:")
print(f"  Accuracy: {accuracy:.4f}")
print(f"  ROC-AUC: {roc_auc:.4f}")
print(f"  Brier Score: {brier_score:.4f}")

with mlflow.start_run(run_name="production_model"):
    mlflow.log_params({
        "model_type": "RandomForestClassifier",
        "n_features": len(feature_order)
    })
    mlflow.log_metrics({
        "accuracy": accuracy,
        "roc_auc": roc_auc,
        "brier_score": brier_score,
        "training_date": float(model_metadata.get('training_date', 0))
    })
    mlflow.sklearn.log_model(model, "model")
    mlflow.log_artifact("model/adversarial_feature_order.json")
    mlflow.log_artifact("model/adversarial_model_metadata.json")
    
    print(f"Logged production model run: {mlflow.active_run().info.run_id}")

print("\n" + "=" * 80)
print("STEP 5: LISTING LOGGED RUNS")
print("=" * 80)

# List all runs in the experiment
runs = mlflow.search_runs(experiment_ids=[experiment_id])
print(f"\nTotal runs in experiment: {len(runs)}")
print("\nRun Summary:")
for idx, run in runs.iterrows():
    print(f"  Run ID: {run['run_id'][:8]}...")
    # Handle missing tags column
    if 'tags' in run and isinstance(run['tags'], dict):
        print(f"    Name: {run['tags'].get('mlflow.runName', 'Unknown')}")
    else:
        print(f"    Name: Unknown")
    print(f"    Status: {run['status']}")
    
    # Display relevant metrics based on run type
    if 'metrics.best_roc_auc' in run and not np.isnan(run['metrics.best_roc_auc']):
        print(f"    Best ROC-AUC: {run['metrics.best_roc_auc']:.4f}")
    if 'metrics.roc_auc' in run and not np.isnan(run['metrics.roc_auc']):
        print(f"    ROC-AUC: {run['metrics.roc_auc']:.4f}")
    if 'metrics.brier_score_uncalibrated' in run and not np.isnan(run['metrics.brier_score_uncalibrated']):
        print(f"    Brier Score (uncalibrated): {run['metrics.brier_score_uncalibrated']:.4f}")
    if 'metrics.brier_score' in run and not np.isnan(run['metrics.brier_score']):
        print(f"    Brier Score: {run['metrics.brier_score']:.4f}")
    if 'metrics.accuracy' in run and not np.isnan(run['metrics.accuracy']):
        print(f"    Accuracy: {run['metrics.accuracy']:.4f}")
    print()

print("\n" + "=" * 80)
print("MLFLOW LOGGING COMPLETE")
print("=" * 80)
print("To view the MLflow UI, run: mlflow ui")
print("Then open: http://localhost:5000")
