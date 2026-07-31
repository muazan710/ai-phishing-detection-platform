"""
Phase 2: Production-Grade Training Pipeline
------------------------------------------
Implements:
- Stratified k-fold cross-validation with confidence intervals
- Hyperparameter tuning with Optuna
- Calibration checking (reliability diagrams)
- MLflow experiment tracking

Usage:
    python backend/train.py --dataset ../data/master_dataset.csv --n-trials 50
"""

import argparse
import json
import os
from pathlib import Path
from datetime import datetime

import mlflow
import mlflow.sklearn
import numpy as np
import optuna
import pandas as pd
from sklearn.calibration import calibration_curve, CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, brier_score_loss
)
from sklearn.model_selection import StratifiedKFold, train_test_split
import matplotlib.pyplot as plt
import seaborn as sns

# Import feature extractor
import sys
sys.path.append(str(Path(__file__).parent))
from services.feature_extractor import build_feature_vector

# MLflow tracking
MLFLOW_TRACKING_URI = os.getenv("MLFLOW_TRACKING_URI", "file://./mlruns")
mlflow.set_tracking_uri(MLFLOW_TRACKING_URI)
mlflow.set_experiment("phishing-detection-v2")


def load_dataset(dataset_path: str) -> tuple[pd.DataFrame, list]:
    """Load dataset and extract feature order."""
    df = pd.read_csv(dataset_path)
    
    # Assume dataset has 'url' and 'label' columns
    # Extract features for all URLs
    feature_order = None
    with open('../model/feature_order.json') as f:
        feature_order = json.load(f)['feature_order']
    
    print(f"Loaded {len(df)} samples from {dataset_path}")
    return df, feature_order


def extract_features_batch(df: pd.DataFrame, feature_order: list) -> np.ndarray:
    """Extract features for all URLs in batch."""
    features = []
    for url in df['url']:
        feature_vector, _ = build_feature_vector(url, feature_order)
        features.append(feature_vector)
    return np.array(features)


def calculate_confidence_interval(scores: list, confidence: float = 0.95) -> tuple:
    """Calculate confidence interval for a list of scores."""
    n = len(scores)
    mean = np.mean(scores)
    std_err = np.std(scores) / np.sqrt(n)
    margin = std_err * 1.96  # 95% CI
    return mean, mean - margin, mean + margin


def evaluate_model(model, X_test, y_test) -> dict:
    """Evaluate model with multiple metrics."""
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    
    metrics = {
        'accuracy': accuracy_score(y_test, y_pred),
        'precision': precision_score(y_test, y_pred),
        'recall': recall_score(y_test, y_pred),
        'f1': f1_score(y_test, y_pred),
        'roc_auc': roc_auc_score(y_test, y_proba),
        'brier_score': brier_score_loss(y_test, y_proba),
    }
    
    return metrics


def plot_calibration_curve(y_true, y_proba, model_name: str, save_path: str):
    """Plot calibration curve to check if probabilities are well-calibrated."""
    prob_true, prob_pred = calibration_curve(y_true, y_proba, n_bins=10)
    
    plt.figure(figsize=(10, 6))
    plt.plot([0, 1], [0, 1], linestyle='--', label='Perfectly calibrated')
    plt.plot(prob_pred, prob_true, marker='o', label=model_name)
    plt.xlabel('Mean predicted probability')
    plt.ylabel('Fraction of positives')
    plt.title(f'Calibration Curve - {model_name}')
    plt.legend()
    plt.savefig(save_path)
    plt.close()
    
    return save_path


def stratified_kfold_cv(X, y, model, n_splits: int = 5) -> dict:
    """Perform stratified k-fold cross-validation with confidence intervals."""
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    
    metrics_list = {
        'accuracy': [],
        'precision': [],
        'recall': [],
        'f1': [],
        'roc_auc': [],
    }
    
    for fold, (train_idx, val_idx) in enumerate(skf.split(X, y)):
        X_train, X_val = X[train_idx], X[val_idx]
        y_train, y_val = y[train_idx], y[val_idx]
        
        model.fit(X_train, y_train)
        metrics = evaluate_model(model, X_val, y_val)
        
        for key in metrics_list:
            metrics_list[key].append(metrics[key])
        
        print(f"Fold {fold + 1}: Accuracy={metrics['accuracy']:.4f}, F1={metrics['f1']:.4f}")
    
    # Calculate confidence intervals
    results = {}
    for key, values in metrics_list.items():
        mean, lower, upper = calculate_confidence_interval(values)
        results[key] = {
            'mean': mean,
            'ci_lower': lower,
            'ci_upper': upper,
            'values': values
        }
    
    return results


def objective(trial, X_train, y_train, X_val, y_val, model_type: str):
    """Optuna objective function for hyperparameter tuning."""
    
    if model_type == 'random_forest':
        params = {
            'n_estimators': trial.suggest_int('n_estimators', 50, 300),
            'max_depth': trial.suggest_int('max_depth', 5, 30),
            'min_samples_split': trial.suggest_int('min_samples_split', 2, 20),
            'min_samples_leaf': trial.suggest_int('min_samples_leaf', 1, 10),
            'max_features': trial.suggest_categorical('max_features', ['sqrt', 'log2', None]),
        }
        model = RandomForestClassifier(**params, random_state=42, n_jobs=-1)
    
    elif model_type == 'extra_trees':
        params = {
            'n_estimators': trial.suggest_int('n_estimators', 50, 300),
            'max_depth': trial.suggest_int('max_depth', 5, 30),
            'min_samples_split': trial.suggest_int('min_samples_split', 2, 20),
            'min_samples_leaf': trial.suggest_int('min_samples_leaf', 1, 10),
        }
        model = ExtraTreesClassifier(**params, random_state=42, n_jobs=-1)
    
    elif model_type == 'hist_gradient_boosting':
        params = {
            'max_iter': trial.suggest_int('max_iter', 50, 300),
            'max_depth': trial.suggest_int('max_depth', 3, 20),
            'learning_rate': trial.suggest_float('learning_rate', 0.01, 0.3, log=True),
            'l2_regularization': trial.suggest_float('l2_regularization', 0.0, 1.0),
        }
        model = HistGradientBoostingClassifier(**params, random_state=42)
    
    elif model_type == 'logistic_regression':
        params = {
            'C': trial.suggest_float('C', 0.001, 100, log=True),
            'penalty': trial.suggest_categorical('penalty', ['l1', 'l2']),
            'solver': 'liblinear',
        }
        model = LogisticRegression(**params, random_state=42, max_iter=1000)
    
    model.fit(X_train, y_train)
    y_pred = model.predict(X_val)
    
    return f1_score(y_val, y_pred)


def hyperparameter_tuning(X_train, y_train, X_val, y_val, model_type: str, n_trials: int = 50):
    """Perform hyperparameter tuning with Optuna."""
    study = optuna.create_study(direction='maximize')
    study.optimize(
        lambda trial: objective(trial, X_train, y_train, X_val, y_val, model_type),
        n_trials=n_trials
    )
    
    return study.best_params, study.best_value


def main():
    parser = argparse.ArgumentParser(description='Production-grade training pipeline')
    parser.add_argument('--dataset', type=str, required=True, help='Path to dataset CSV')
    parser.add_argument('--n-trials', type=int, default=50, help='Number of Optuna trials')
    parser.add_argument('--n-splits', type=int, default=5, help='Number of CV folds')
    parser.add_argument('--model', type=str, default='random_forest', 
                       choices=['random_forest', 'extra_trees', 'hist_gradient_boosting', 'logistic_regression'])
    args = parser.parse_args()
    
    print(f"Starting training pipeline for {args.model}")
    print(f"Dataset: {args.dataset}")
    print(f"Optuna trials: {args.n_trials}")
    print(f"CV folds: {args.n_splits}")
    
    # Load data
    df, feature_order = load_dataset(args.dataset)
    
    # Extract features
    print("Extracting features...")
    X = extract_features_batch(df, feature_order)
    y = df['label'].values
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train, y_train, test_size=0.2, stratify=y_train, random_state=42
    )
    
    print(f"Train: {len(X_train)}, Val: {len(X_val)}, Test: {len(X_test)}")
    
    # Start MLflow run
    with mlflow.start_run():
        mlflow.log_params({
            'model_type': args.model,
            'n_trials': args.n_trials,
            'n_splits': args.n_splits,
            'train_size': len(X_train),
            'val_size': len(X_val),
            'test_size': len(X_test),
        })
        
        # Hyperparameter tuning
        print("\n=== Hyperparameter Tuning with Optuna ===")
        best_params, best_score = hyperparameter_tuning(
            X_train, y_train, X_val, y_val, args.model, args.n_trials
        )
        print(f"Best params: {best_params}")
        print(f"Best F1: {best_score:.4f}")
        
        mlflow.log_params(best_params)
        mlflow.log_metric('best_val_f1', best_score)
        
        # Train final model with best params
        print("\n=== Training Final Model ===")
        if args.model == 'random_forest':
            model = RandomForestClassifier(**best_params, random_state=42, n_jobs=-1)
        elif args.model == 'extra_trees':
            model = ExtraTreesClassifier(**best_params, random_state=42, n_jobs=-1)
        elif args.model == 'hist_gradient_boosting':
            model = HistGradientBoostingClassifier(**best_params, random_state=42)
        elif args.model == 'logistic_regression':
            model = LogisticRegression(**best_params, random_state=42, max_iter=1000)
        
        model.fit(X_train, y_train)
        
        # Stratified k-fold CV
        print("\n=== Stratified K-Fold Cross-Validation ===")
        cv_results = stratified_kfold_cv(X_train, y_train, model, args.n_splits)
        
        for metric, results in cv_results.items():
            print(f"{metric}: {results['mean']:.4f} (95% CI: {results['ci_lower']:.4f} - {results['ci_upper']:.4f})")
            mlflow.log_metric(f'cv_{metric}_mean', results['mean'])
            mlflow.log_metric(f'cv_{metric}_ci_lower', results['ci_lower'])
            mlflow.log_metric(f'cv_{metric}_ci_upper', results['ci_upper'])
        
        # Test set evaluation
        print("\n=== Test Set Evaluation ===")
        test_metrics = evaluate_model(model, X_test, y_test)
        for metric, value in test_metrics.items():
            print(f"{metric}: {value:.4f}")
            mlflow.log_metric(f'test_{metric}', value)
        
        # Calibration check
        print("\n=== Calibration Check ===")
        y_test_proba = model.predict_proba(X_test)[:, 1]
        calibration_plot_path = f"calibration_{args.model}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
        plot_calibration_curve(y_test, y_test_proba, args.model, calibration_plot_path)
        mlflow.log_artifact(calibration_plot_path)
        
        # Apply calibration if needed
        brier_score = test_metrics['brier_score']
        print(f"Brier Score: {brier_score:.4f}")
        
        if brier_score > 0.2:  # Threshold for poor calibration
            print("Model appears poorly calibrated. Applying Platt scaling...")
            calibrated_model = CalibratedClassifierCV(model, method='sigmoid', cv='prefit')
            calibrated_model.fit(X_val, y_val)
            
            y_calibrated_proba = calibrated_model.predict_proba(X_test)[:, 1]
            calibrated_brier = brier_score_loss(y_test, y_calibrated_proba)
            print(f"Calibrated Brier Score: {calibrated_brier:.4f}")
            
            mlflow.log_metric('calibrated_brier_score', calibrated_brier)
            
            # Use calibrated model
            model = calibrated_model
        
        # Save model
        model_path = f"../model/{args.model}_tuned.joblib"
        import joblib
        joblib.dump(model, model_path)
        mlflow.log_artifact(model_path)
        
        print(f"\nModel saved to {model_path}")
        print("Training pipeline complete!")


if __name__ == '__main__':
    main()
