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
import scipy.stats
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
    """Calculate confidence interval for a list of scores using t-distribution.
    
    Uses t-distribution instead of normal approximation for small sample sizes,
    which is more accurate for k-fold CV where k is typically 5-10.
    """
    scores = np.array(scores)
    n = len(scores)
    mean = np.mean(scores)
    std_err = scipy.stats.sem(scores)  # Standard error of the mean
    
    # Use t-distribution for small samples
    t_critical = scipy.stats.t.ppf((1 + confidence) / 2, df=n-1)
    margin = std_err * t_critical
    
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


def stratified_kfold_cv(X, y, model, n_splits: int = 10) -> dict:
    """Perform stratified k-fold cross-validation with confidence intervals.
    
    Uses 10-fold CV by default for more reliable confidence intervals.
    Evaluates all metrics with proper confidence intervals using t-distribution.
    """
    from sklearn.model_selection import cross_validate
    from sklearn.metrics import make_scorer
    
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    
    # Define all metrics to evaluate
    scoring = {
        'accuracy': make_scorer(accuracy_score),
        'precision': make_scorer(precision_score),
        'recall': make_scorer(recall_score),
        'f1': make_scorer(f1_score),
        'roc_auc': make_scorer(roc_auc_score, needs_proba=True),
        'brier_score': make_scorer(brier_score_loss, needs_proba=True),
    }
    
    # Perform cross-validation
    cv_results = cross_validate(
        model, X, y,
        cv=skf,
        scoring=scoring,
        return_train_score=False,
        n_jobs=-1
    )
    
    # Calculate confidence intervals for each metric
    results = {}
    for metric in scoring.keys():
        test_scores = cv_results[f'test_{metric}']
        mean, lower, upper = calculate_confidence_interval(test_scores)
        results[metric] = {
            'mean': mean,
            'ci_lower': lower,
            'ci_upper': upper,
            'std': np.std(test_scores),
            'fold_scores': test_scores.tolist()
        }
        
        print(f"{metric}: {mean:.4f} ± {np.std(test_scores):.4f} (95% CI: [{lower:.4f}, {upper:.4f}])")
    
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
    
    print(f"Total samples: {len(X)}")
    print(f"Label distribution: {np.bincount(y)}")
    
    # For production-grade pipeline, use stratified k-fold CV on full dataset
    # Hold out a small test set only for final unbiased evaluation
    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X, y, test_size=0.15, stratify=y, random_state=42
    )
    
    print(f"Train+CV: {len(X_train_full)}, Hold-out Test: {len(X_test)}")
    
    # Start MLflow run with enhanced tracking
    with mlflow.start_run() as run:
        # Log run tags for organization
        mlflow.set_tags({
            'project': 'phishing-detection',
            'stage': 'training',
            'model_family': args.model,
            'framework': 'sklearn',
            'calibration': 'auto'
        })
        
        # Log training parameters
        mlflow.log_params({
            'model_type': args.model,
            'n_trials': args.n_trials,
            'n_splits': args.n_splits,
            'train_cv_size': len(X_train_full),
            'test_size': len(X_test),
            'dataset_path': args.dataset,
            'sklearn_version': '1.9.0',
            'random_state': 42
        })
        
        # Log dataset info
        mlflow.log_params({
            'total_samples': len(X),
            'phishing_samples': int(np.sum(y)),
            'legitimate_samples': int(len(y) - np.sum(y)),
            'feature_count': len(feature_order)
        })
        
        # Log system info
        mlflow.log_params({
            'python_version': '3.9+',
            'mlflow_version': '2.x'
        })
        
        # Set run description
        mlflow.set_tag(
            'mlflow.note.content',
            f"Training {args.model} with {args.n_trials} Optuna trials and {args.n_splits}-fold stratified CV. "
            f"Dataset: {args.dataset}. "
            f"Auto-calibration enabled if Brier score > 0.2."
        )
        
        # Hyperparameter tuning using a small validation split from training data
        print("\n=== Hyperparameter Tuning with Optuna ===")
        X_tune, X_val, y_tune, y_val = train_test_split(
            X_train_full, y_train_full, test_size=0.2, stratify=y_train_full, random_state=42
        )
        
        best_params, best_score = hyperparameter_tuning(
            X_tune, y_tune, X_val, y_val, args.model, args.n_trials
        )
        print(f"Best params: {best_params}")
        print(f"Best F1: {best_score:.4f}")
        
        mlflow.log_params(best_params)
        mlflow.log_metric('best_val_f1', best_score)
        
        # Train final model with best params on full training+CV data
        print("\n=== Training Final Model ===")
        if args.model == 'random_forest':
            model = RandomForestClassifier(**best_params, random_state=42, n_jobs=-1)
        elif args.model == 'extra_trees':
            model = ExtraTreesClassifier(**best_params, random_state=42, n_jobs=-1)
        elif args.model == 'hist_gradient_boosting':
            model = HistGradientBoostingClassifier(**best_params, random_state=42)
        elif args.model == 'logistic_regression':
            model = LogisticRegression(**best_params, random_state=42, max_iter=1000)
        
        model.fit(X_train_full, y_train_full)
        
        # Stratified k-fold CV on full training data
        print("\n=== Stratified K-Fold Cross-Validation ===")
        cv_results = stratified_kfold_cv(X_train_full, y_train_full, model, args.n_splits)
        
        for metric, results in cv_results.items():
            print(f"{metric}: {results['mean']:.4f} ± {results['std']:.4f} (95% CI: [{results['ci_lower']:.4f}, {results['ci_upper']:.4f}])")
            mlflow.log_metric(f'cv_{metric}_mean', results['mean'])
            mlflow.log_metric(f'cv_{metric}_std', results['std'])
            mlflow.log_metric(f'cv_{metric}_ci_lower', results['ci_lower'])
            mlflow.log_metric(f'cv_{metric}_ci_upper', results['ci_upper'])
        
        # Hold-out test set evaluation (unbiased final estimate)
        print("\n=== Hold-out Test Set Evaluation ===")
        test_metrics = evaluate_model(model, X_test, y_test)
        for metric, value in test_metrics.items():
            print(f"{metric}: {value:.4f}")
            mlflow.log_metric(f'test_{metric}', value)
        
        # Calibration check on test set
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
        
        # Save model with CV metrics in metadata
        model_path = f"../model/final_model.joblib"
        import joblib
        joblib.dump(model, model_path)
        
        # Save model metadata with CV confidence intervals
        metadata = {
            'model_type': args.model,
            'model_params': best_params,
            'sklearn_version': '1.9.0',
            'training_date': datetime.now().isoformat(),
            'features': feature_order,
            'n_features': len(feature_order),
            'target_column': 'label',
            'cv_metrics': {
                metric: {
                    'mean': results['mean'],
                    'std': results['std'],
                    'ci_95_lower': results['ci_lower'],
                    'ci_95_upper': results['ci_upper'],
                }
                for metric, results in cv_results.items()
            },
            'cv_config': {
                'n_splits': args.n_splits,
                'stratified': True,
                'shuffle': True,
                'random_state': 42
            },
            'test_metrics': test_metrics,
            'train_samples': len(X_train_full),
            'test_samples': len(X_test),
        }
        
        metadata_path = f"../model/model_metadata.json"
        with open(metadata_path, 'w') as f:
            json.dump(metadata, f, indent=2)
        
        mlflow.log_artifact(model_path)
        mlflow.log_artifact(metadata_path)
        
        # Log model with MLflow's model registry
        mlflow.sklearn.log_model(
            model,
            "model",
            registered_model_name=f"phishing-detector-{args.model}",
            signature=None,
            input_example=X_train_full[:1]
        )
        
        # Log run ID for reference
        print(f"\nMLflow Run ID: {run.info.run_id}")
        print(f"MLflow Tracking URI: {MLFLOW_TRACKING_URI}")
        print(f"Model saved to {model_path}")
        print(f"Metadata saved to {metadata_path}")
        print("Training pipeline complete!")
        print("\nView experiments with: mlflow ui")


if __name__ == '__main__':
    main()
