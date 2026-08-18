# Why Global Feature Importance is Not Explainability, and What SHAP Actually Buys Us

## Executive Summary

Global feature importance and SHAP (SHapley Additive exPlanations) serve fundamentally different purposes. Global importance is a **model diagnostic tool**, while SHAP provides **true explainability**. Confusing the two leads to a false sense of transparency and can mask critical model failures.

## The Core Distinction

### Global Feature Importance
Global feature importance tells us which features are generally important **on average** across all predictions. It answers the question: *"What does the model care about in aggregate?"*

**How it works:**
- Random Forest: Average reduction in impurity across all trees
- Gradient Boosting: Average gain from splits on each feature
- Logistic Regression: Absolute magnitude of coefficients

**What it provides:**
- A ranked list of features by average importance
- Insight into which features the model uses most frequently
- Guidance for feature selection during model development

**What it CANNOT provide:**
- Why the model made a SPECIFIC prediction
- Whether a feature pushed toward or away from the target
- How feature impact changes based on context
- Verification of reasoning for individual cases

### SHAP (SHapley Additive exPlanations)
SHAP provides **local explanations**—it breaks down each individual prediction into feature-level contributions. It answers the question: *"Why did the model classify THIS specific instance as phishing?"*

**How it works:**
- Based on game theory (Shapley values from cooperative games)
- Calculates each feature's contribution to the difference between the actual prediction and the average prediction
- Guarantees consistency and local accuracy

**What it provides:**
- Per-prediction feature attributions
- Directionality (positive = pushes toward phishing, negative = pushes toward legitimate)
- Magnitude of each feature's impact
- Ability to debug individual predictions
- Context-dependent effects and feature interactions

## Why Global Importance is NOT Explainability

### Example: The "High Entropy" Fallacy

Global importance might show that `entropy_path` is the most important feature for phishing detection. A security analyst might conclude: *"High entropy paths indicate phishing."*

**This is wrong.** Global importance only tells us that entropy path is frequently used in predictions—it doesn't tell us:

1. **Direction**: Does high entropy make URLs MORE or LESS phishing-like?
2. **Context**: Does the impact of entropy depend on other features (e.g., domain age)?
3. **Individual cases**: For THIS specific URL, did entropy contribute to the phishing prediction?

**Reality**: In many phishing detection models, the same feature can push in opposite directions depending on context:
- High entropy + new domain → pushes toward phishing
- High entropy + established domain → might push toward legitimate (complex URL structure)

Global importance completely misses this nuance.

### The "Average" Problem

Global importance averages out feature impacts across all predictions. This is mathematically equivalent to saying:

> "On average, this feature is important."

But for security decisions, we don't care about averages—we care about **individual cases**:

- "Is THIS URL safe?"
- "Why did the model flag THIS specific email?"
- "Can I trust THIS prediction?"

Global importance cannot answer these questions.

## What SHAP Actually Buys Us

### 1. Per-Prediction Explanations

SHAP provides a complete breakdown of each prediction:

```
URL: http://suspicious-site.com/login
Prediction: PHISHING (confidence: 0.87)

Feature Contributions:
- domain_age_days: -0.42 (pushes toward legitimate)
- entropy_path: +0.35 (pushes toward phishing)
- has_mx_record: -0.28 (pushes toward legitimate)
- uses_https: +0.22 (pushes toward phishing)
- URLSimilarityIndex: +0.18 (pushes toward phishing)
```

This shows exactly WHY the model made this decision.

### 2. Directionality

Global importance: "Feature X is important (score: 0.85)"  
SHAP: "Feature X contributed +0.35 to THIS prediction (pushed toward phishing)"

Directionality is critical for understanding and trust.

### 3. Context-Dependence

SHAP reveals how feature impact changes based on context:

```
Case 1: High entropy + new domain → entropy contributes +0.40 (phishing)
Case 2: High entropy + old domain → entropy contributes -0.15 (legitimate)
```

Global importance would average these to ~0.125, missing the critical context dependence.

### 4. Debugging Capability

When a model makes a wrong prediction, SHAP allows you to examine exactly why:

```
Wrong Prediction: Legitimate site classified as phishing
SHAP Analysis:
- entropy_path: +0.52 (unusually high impact)
- has_www: +0.31 (normally neutral)
→ Model over-weighted these features for this specific case
```

This enables targeted fixes (feature engineering, model calibration, etc.).

### 5. Trust and Transparency

Users can verify the model's reasoning for each case:

```
Analyst: "Why did you flag this URL?"
Model (via SHAP): "Because it has a new domain (-0.42), high path entropy (+0.35), 
                 and no HTTPS certificate (+0.22). These factors pushed the prediction 
                 toward phishing with 87% confidence."
```

This builds trust and enables human oversight.

### 6. Regulatory Compliance

GDPR's "right to explanation" requires per-individual explanations. Global importance is insufficient for regulatory compliance. SHAP provides the explanations regulators require.

## Practical Implications for Phishing Detection

### Before SHAP (Global Importance Only)

```
Model Prediction: PHISHING
Analyst Question: "Why?"
Answer: "The model uses entropy_path, domain_age_days, and URLSimilarityIndex 
        as its most important features."
Analyst Response: "But did THIS URL have high entropy? Was the domain new? 
                  I don't know if I can trust this."
```

### After SHAP (True Explainability)

```
Model Prediction: PHISHING
Analyst Question: "Why?"
Answer: "For THIS specific URL:
        - domain_age_days = 3 days (contributed +0.42 toward phishing)
        - entropy_path = 4.2 (contributed +0.35 toward phishing)
        - uses_https = False (contributed +0.22 toward phishing)
        These factors combined to produce 87% confidence in phishing."
Analyst Response: "That makes sense. A 3-day-old domain with high entropy 
                  and no HTTPS is indeed suspicious. I trust this prediction."
```

## When to Use Each

### Use Global Importance For:
- Model development and feature selection
- Understanding which features the model uses
- Identifying potentially irrelevant features
- High-level model diagnostics

### Use SHAP For:
- Explaining individual predictions to users
- Debugging model errors
- Building trust with stakeholders
- Regulatory compliance
- Security incident response
- Human-AI collaboration workflows

## Conclusion

Global feature importance is a valuable tool for model development, but it is **not explainability**. It cannot answer the most important questions in security-critical applications:

- "Why did the model make THIS specific decision?"
- "Can I trust THIS prediction?"
- "What would happen if this feature were different?"

SHAP provides true explainability by breaking down each prediction into feature-level contributions, showing directionality, revealing context-dependence, and enabling verification of individual cases.

For phishing detection—where trust, transparency, and the ability to debug individual predictions are paramount—SHAP (or similar local explanation methods) is not optional. It's essential for building systems that users can understand, trust, and effectively use.

## Further Reading

- Lundberg, S. M., & Lee, S. I. (2017). "A Unified Approach to Interpreting Model Predictions" (SHAP paper)
- "Interpretable Machine Learning" by Christoph Molnar (free online book)
- "Explainable AI (XAI): Concepts, Taxonomies, Opportunities and Challenges toward Responsible AI" (survey paper)
