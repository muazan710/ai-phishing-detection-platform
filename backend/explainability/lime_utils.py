"""
LIME Explainer Utilities
-------------------------
Provides LIME (Local Interpretable Model-agnostic Explanations) 
alongside SHAP for comparison. LIME is a local linear approximation
method that can disagree with SHAP's exact Shapley values.

Dependencies:
    lime
    numpy
    sklearn
"""

from __future__ import annotations

import numpy as np
from lime.lime_tabular import LimeTabularExplainer


class LimeExplainer:
    """Wrapper around LIME's LimeTabularExplainer for URL feature explanations."""
    
    def __init__(self, training_data: np.ndarray, feature_names: list[str], 
                 mode: str = "classification", random_state: int = 42):
        """
        Initialize LIME explainer with training data background.
        
        Args:
            training_data: Background dataset for LIME to sample from
            feature_names: List of feature names matching training_data columns
            mode: 'classification' or 'regression'
            random_state: Random seed for reproducibility
        """
        self.feature_names = feature_names
        self.explainer = LimeTabularExplainer(
            training_data=training_data,
            feature_names=feature_names,
            mode=mode,
            random_state=random_state,
            discretize_continuous=False  # Keep features continuous for entropy values
        )
    
    def explain_instance(self, instance: np.ndarray, predict_fn, 
                        num_features: int = 8, num_samples: int = 5000) -> dict:
        """
        Explain a single instance using LIME.
        
        Args:
            instance: Feature vector to explain (1D array)
            predict_fn: Model prediction function (should return probabilities)
            num_features: Number of top features to return
            num_samples: Number of perturbed samples for LIME
            
        Returns:
            Dictionary with LIME explanation results
        """
        # LIME expects instance as 2D array
        if instance.ndim == 1:
            instance = instance.reshape(1, -1)
        
        # Get LIME explanation
        explanation = self.explainer.explain_instance(
            instance[0],
            predict_fn,
            num_features=num_features,
            num_samples=num_samples
        )
        
        # Extract top features with their LIME weights
        lime_features = []
        for feature_name, weight in explanation.as_list():
            lime_features.append({
                "feature": feature_name,
                "lime_weight": round(weight, 5),
                "direction": "increases_risk" if weight > 0 else "decreases_risk"
            })
        
        return {
            "lime_features": lime_features,
            "score": explanation.score
        }


def format_lime_for_comparison(lime_result: dict, raw_features: dict) -> list[dict]:
    """
    Format LIME results to match SHAP format for easy comparison.
    
    Args:
        lime_result: Result from LimeExplainer.explain_instance()
        raw_features: Dictionary of raw feature values
        
    Returns:
        List of feature dicts matching SHAP format
    """
    formatted = []
    for feat in lime_result["lime_features"]:
        formatted.append({
            "feature": feat["feature"],
            "value": raw_features.get(feat["feature"]),
            "lime_weight": feat["lime_weight"],
            "direction": feat["direction"]
        })
    return formatted
