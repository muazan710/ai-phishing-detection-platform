import pandas as pd
import numpy as np
import joblib
from pathlib import Path
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.metrics import make_scorer, accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
import json
import scipy.stats

# Load the final model
MODEL_DIR = Path("model")
model = joblib.load(MODEL_DIR / "final_model.joblib")

# Load feature order
with open(MODEL_DIR / "feature_order.json") as f:
    feature_order = json.load(f)["feature_order"]

print(f"Model type: {type(model).__name__}")
print(f"Number of features: {len(feature_order)}")

# Load the master dataset
DATA_DIR = Path("dataset/processed")
df = pd.read_csv(DATA_DIR / "master_dataset.csv")

print(f"Dataset shape: {df.shape}")
print(f"Label distribution:")
print(df['label'].value_counts())

# Prepare features and target
X = df[feature_order]
y = df['label']

print(f"X shape: {X.shape}")
print(f"y shape: {y.shape}")

# Define scoring metrics
scoring = {
    'accuracy': make_scorer(accuracy_score),
    'precision': make_scorer(precision_score),
    'recall': make_scorer(recall_score),
    'f1': make_scorer(f1_score),
    'roc_auc': 'roc_auc'  # Use string for built-in scorer that handles predict_proba
}

# Perform stratified 10-fold cross-validation
cv = StratifiedKFold(n_splits=10, shuffle=True, random_state=42)

cv_results = cross_validate(
    model, X, y,
    cv=cv,
    scoring=scoring,
    return_train_score=False,
    n_jobs=-1
)

print("Cross-validation completed.")

# Calculate mean and confidence intervals (95% CI)
def mean_confidence_interval(data, confidence=0.95):
    a = 1.0 * np.array(data)
    n = len(a)
    m, se = np.mean(a), scipy.stats.sem(a)
    h = se * scipy.stats.t.ppf((1 + confidence) / 2., n-1)
    return m, m-h, m+h

metrics_summary = {}
for metric in scoring.keys():
    test_scores = cv_results[f'test_{metric}']
    mean, ci_lower, ci_upper = mean_confidence_interval(test_scores)
    metrics_summary[metric] = {
        'mean': mean,
        'std': np.std(test_scores),
        'ci_95_lower': ci_lower,
        'ci_95_upper': ci_upper,
        'fold_scores': test_scores.tolist()
    }

# Display results
print("\nCross-Validation Metrics (10-fold stratified):")
print("="*60)
for metric, stats in metrics_summary.items():
    print(f"\n{metric.upper()}:")
    print(f"  Mean: {stats['mean']:.4f}")
    print(f"  Std:  {stats['std']:.4f}")
    print(f"  95% CI: [{stats['ci_95_lower']:.4f}, {stats['ci_95_upper']:.4f}]")

# Save results to CSV
results_dir = Path("results")
results_dir.mkdir(exist_ok=True)

# Create summary dataframe
summary_df = pd.DataFrame({
    'metric': list(metrics_summary.keys()),
    'mean': [stats['mean'] for stats in metrics_summary.values()],
    'std': [stats['std'] for stats in metrics_summary.values()],
    'ci_95_lower': [stats['ci_95_lower'] for stats in metrics_summary.values()],
    'ci_95_upper': [stats['ci_95_upper'] for stats in metrics_summary.values()]
})

summary_df.to_csv(results_dir / "cross_validation_metrics.csv", index=False)
print(f"\nSaved summary to {results_dir / 'cross_validation_metrics.csv'}")

# Also save detailed fold scores
detailed_df = pd.DataFrame({
    metric: stats['fold_scores'] 
    for metric, stats in metrics_summary.items()
})
detailed_df.to_csv(results_dir / "cross_validation_fold_scores.csv", index=False)
print(f"Saved fold scores to {results_dir / 'cross_validation_fold_scores.csv'}")
