from sklearn.ensemble import (
    RandomForestClassifier,
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
)

from sklearn.linear_model import LogisticRegression

from xgboost import XGBClassifier

try:
    from lightgbm import LGBMClassifier
    LIGHTGBM_AVAILABLE = True
except ImportError:
    LIGHTGBM_AVAILABLE = False


# =====================================================
# MODELS
# =====================================================

MODELS = {
    "Random Forest": RandomForestClassifier(
        random_state=42,
        n_jobs=-1,
    ),

    "Extra Trees": ExtraTreesClassifier(
        random_state=42,
        n_jobs=-1,
    ),

    "HistGradientBoosting": HistGradientBoostingClassifier(
        random_state=42,
    ),

    "Logistic Regression": LogisticRegression(
        max_iter=5000,
        random_state=42,
    ),

    "XGBoost": XGBClassifier(
        eval_metric="logloss",
        random_state=42,
    ),
}

if LIGHTGBM_AVAILABLE:
    MODELS["LightGBM"] = LGBMClassifier(
        random_state=42,
        verbose=-1,
    )


# =====================================================
# HYPERPARAMETER SEARCH SPACE
# =====================================================

PARAMETER_GRIDS = {

    "Random Forest": {

        "n_estimators": [300, 500, 700],

        "max_depth": [None, 20, 40, 60],

        "min_samples_split": [2, 5, 10],

        "min_samples_leaf": [1, 2, 4],

        "max_features": ["sqrt", "log2"],

        "bootstrap": [True, False],
    },

    "Extra Trees": {

        "n_estimators": [300, 500, 700],

        "max_depth": [None, 20, 40, 60],

        "min_samples_split": [2, 5, 10],

        "min_samples_leaf": [1, 2, 4],

        "max_features": ["sqrt", "log2"],
    },

    "HistGradientBoosting": {

        "learning_rate": [0.03, 0.05, 0.1],

        "max_depth": [None, 10, 20],

        "max_iter": [100, 200, 300],

        "min_samples_leaf": [20, 50],
    },

    "Logistic Regression": {

        "C": [0.01, 0.1, 1, 10],

        "solver": ["lbfgs", "saga"],
    },

    "XGBoost": {

        "n_estimators": [300, 500],

        "learning_rate": [0.03, 0.05, 0.1],

        "max_depth": [6, 8, 10],

        "subsample": [0.8, 0.9, 1.0],

        "colsample_bytree": [0.8, 0.9, 1.0],

        "min_child_weight": [1, 3, 5],
    },
}

if LIGHTGBM_AVAILABLE:

    PARAMETER_GRIDS["LightGBM"] = {

        "n_estimators": [300, 500],

        "learning_rate": [0.03, 0.05, 0.1],

        "num_leaves": [31, 63, 127],

        "feature_fraction": [0.8, 0.9, 1.0],

        "bagging_fraction": [0.8, 0.9, 1.0],

        "min_child_samples": [20, 50],
    }