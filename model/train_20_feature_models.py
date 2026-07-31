"""Train every comparison model using the exact 20 live-API features.

Run from the project root after activating the virtual environment:
    .\\.venv\\Scripts\\python.exe .\\model\\train_20_feature_models.py

The script keeps the production final_model.joblib untouched.  Its new files
are written to backend/models_20_features/, which the comparison API reads.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline

try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None

try:
    from lightgbm import LGBMClassifier
except ImportError:
    LGBMClassifier = None


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "dataset" / "processed"
OUTPUT_DIR = PROJECT_ROOT / "backend" / "models_20_features"
MASTER_DATASET = DATA_DIR / "master_dataset.csv"


def load_features() -> list[str]:
    features = pd.read_csv(DATA_DIR / "selected_features.csv")["Feature"].tolist()
    if len(features) != 20:
        raise ValueError(f"Expected exactly 20 selected features, found {len(features)}.")
    return features


def load_dataset(features: list[str]) -> tuple[pd.DataFrame, pd.Series]:
    """Load only the live-compatible columns from the master engineered data.

    The older X_train/X_valid/X_test artifacts contain the legacy 127-column
    schema and do not include all 20 runtime feature names.
    """
    required = ["label", *features]
    frame = pd.read_csv(MASTER_DATASET, usecols=required)
    missing = [column for column in required if column not in frame.columns]
    if missing:
        raise ValueError(f"Master dataset is missing required columns: {missing}")
    return frame[features], frame["label"]


def model_definitions() -> dict[str, object]:
    models: dict[str, object] = {
        "random_forest": RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1),
        "extra_trees": ExtraTreesClassifier(n_estimators=300, random_state=42, n_jobs=-1),
        "histgradientboosting": HistGradientBoostingClassifier(max_iter=300, random_state=42),
        # The master dataset has a small number of missing WHOIS/content
        # values.  A pipeline guarantees the same median imputation at API
        # prediction time as during model fitting.
        "logistic_regression": make_pipeline(
            SimpleImputer(strategy="median"),
            LogisticRegression(max_iter=5000, random_state=42, n_jobs=-1),
        ),
    }
    if XGBClassifier is not None:
        models["xgboost"] = XGBClassifier(
            n_estimators=300, learning_rate=0.05, max_depth=8,
            eval_metric="logloss", random_state=42, n_jobs=-1,
        )
    else:
        print("[skip] XGBoost is not installed.")
    if LGBMClassifier is not None:
        models["lightgbm"] = LGBMClassifier(
            n_estimators=300, learning_rate=0.05, random_state=42,
            n_jobs=-1, verbose=-1,
        )
    else:
        print("[skip] LightGBM is not installed.")
    return models


def evaluate(y_true: pd.Series, predicted, probabilities, training_time: float, display_name: str) -> dict:
    return {
        "Model": display_name,
        "Accuracy": accuracy_score(y_true, predicted),
        "Precision": precision_score(y_true, predicted, zero_division=0),
        "Recall": recall_score(y_true, predicted, zero_division=0),
        "F1": f1_score(y_true, predicted, zero_division=0),
        "ROC_AUC": roc_auc_score(y_true, probabilities),
        "Training_Time": round(training_time, 2),
        "feature_count": 20,
        "feature_order": load_features(),
    }


def main() -> None:
    features = load_features()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading the master dataset with the 20 live-compatible features...")
    X, y = load_dataset(features)
    X_fit, X_test, y_fit, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    for filename, model in model_definitions().items():
        display_name = filename.replace("_", " ").title()
        model_file = OUTPUT_DIR / f"{filename}.joblib"
        metrics_file = OUTPUT_DIR / f"{filename}.json"
        if model_file.exists() and metrics_file.exists():
            print(f"[skip] {display_name} already completed.")
            continue
        print(f"\nTraining {display_name} on {len(features)} features...")
        started = time.perf_counter()
        model.fit(X_fit, y_fit)
        training_time = time.perf_counter() - started

        predicted = model.predict(X_test)
        probabilities = model.predict_proba(X_test)[:, 1]
        metrics = evaluate(y_test, predicted, probabilities, training_time, display_name)

        joblib.dump(model, model_file)
        metrics_file.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        print(
            f"Saved {filename}: accuracy={metrics['Accuracy']:.4f}, "
            f"F1={metrics['F1']:.4f}, ROC-AUC={metrics['ROC_AUC']:.4f}"
        )

    print(f"\nDone. New comparison models are in: {OUTPUT_DIR}")
    print("Restart the FastAPI backend, then scan a URL in the dashboard.")


if __name__ == "__main__":
    main()
