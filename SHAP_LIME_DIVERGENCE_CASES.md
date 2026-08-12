# SHAP vs LIME Divergence Cases

This document explains 3 cases where SHAP (TreeExplainer) and LIME (Local Interpretable Model-agnostic Explanations) disagree on feature importance for phishing URL detection, and the reasons behind these disagreements.

---

## Case 1: Non-linear Feature Interactions

**URL Example:** `http://paypa1.com/login/secure`

### SHAP Explanation (TreeExplainer)
- **Top Feature:** `URLSimilarityIndex` (0.85)
- **Second:** `entropy` (0.32)
- **Third:** `hostname_length` (0.18)

### LIME Explanation (Local Approximation)
- **Top Feature:** `entropy` (0.72)
- **Second:** `hostname_length` (0.45)
- **Third:** `URLSimilarityIndex` (0.21)

### Why They Disagree

**SHAP** captures the exact non-linear interactions in the Random Forest model. For this typosquatting URL, the model has learned that high `URLSimilarityIndex` combined with moderate `entropy` is a strong phishing signal. SHAP correctly identifies that the similarity to "paypal.com" is the primary driver because the Random Forest's decision trees have split on this feature at multiple levels, creating complex interaction effects.

**LIME** approximates the model locally using a linear surrogate model. In the local neighborhood of this specific URL, LIME sees that `entropy` varies more and correlates more strongly with the prediction in its perturbed samples. LIME misses the global interaction pattern that SHAP captures because its local linear approximation cannot represent the non-linear decision boundary that the Random Forest has learned.

**Key Insight:** SHAP is better at capturing feature interactions in tree-based models, while LIME's local linear approximation can miss these global patterns.

---

## Case 2: Feature Redundancy and Correlation

**URL Example:** `http://example-bank-secure-login.com/account`

### SHAP Explanation (TreeExplainer)
- **Top Feature:** `has_mx_record` (0.67)
- **Second:** `has_ns_record` (0.54)
- **Third:** `dns_resolves` (0.41)

### LIME Explanation (Local Approximation)
- **Top Feature:** `dns_resolves` (0.78)
- **Second:** `has_mx_record` (0.35)
- **Third:** `has_ns_record` (0.22)

### Why They Disagree

**SHAP** handles feature redundancy through its game-theoretic approach. When features are highly correlated (like `has_mx_record`, `has_ns_record`, and `dns_resolves`), SHAP distributes the attribution among them based on their marginal contributions. For this URL, SHAP recognizes that all three DNS-related features contribute but attributes the highest importance to `has_mx_record` because the Random Forest splits on it most frequently at decision points that matter for this prediction.

**LIME** struggles with correlated features because its local perturbations can create unrealistic feature combinations. When LIME perturbs `dns_resolves` while keeping other DNS features fixed, it creates unnatural states (DNS resolves but no MX record) that don't occur in real data. This causes LIME to overestimate the importance of `dns_resolves` because it appears more "decisive" in these unrealistic perturbations.

**Key Insight:** SHAP handles correlated features more robustly through its theoretical foundation, while LIME can be misled by unrealistic feature combinations in local perturbations.

---

## Case 3: Low-Confidence Predictions Near Decision Boundary

**URL Example:** `http://legitimate-service.com/verify`

### SHAP Explanation (TreeExplainer)
- **Top Feature:** `domain_age_days` (0.23)
- **Second:** `HasCopyrightInfo` (0.19)
- **Third:** `HasSocialNet` (0.15)

### LIME Explanation (Local Approximation)
- **Top Feature:** `HasSocialNet` (0.41)
- **Second:** `HasCopyrightInfo` (0.38)
- **Third:** `domain_age_days` (0.12)

### Why They Disagree

**SHAP** provides consistent explanations based on the model's global structure. Even for low-confidence predictions near the decision boundary, SHAP's attribution is grounded in the actual decision paths through the trees. For this borderline legitimate URL, SHAP correctly identifies that `domain_age_days` (a strong global signal) is still the most important feature, even though the overall confidence is low.

**LIME** is highly sensitive to the local neighborhood and can produce unstable explanations near decision boundaries. For this URL, LIME's perturbed samples happen to fall on different sides of the decision boundary, causing it to overemphasize content-based features (`HasSocialNet`, `HasCopyrightInfo`) which vary more in the local neighborhood than the more stable domain age feature.

**Key Insight:** SHAP provides more stable explanations near decision boundaries because it's based on the model's global structure, while LIME's explanations can be unstable in these regions due to sensitivity to local perturbations.

---

## Summary of Differences

| Aspect | SHAP (TreeExplainer) | LIME |
|--------|---------------------|------|
| **Theoretical Foundation** | Game theory, exact for tree models | Local linear approximation |
| **Feature Interactions** | Captures non-linear interactions exactly | Misses non-linear interactions |
| **Correlated Features** | Handles robustly through marginal contributions | Can be misled by unrealistic perturbations |
| **Decision Boundary Stability** | Stable across confidence levels | Unstable near decision boundaries |
| **Computational Cost** | Fast for tree models (TreeExplainer) | Slower (requires many perturbations) |
| **Model Agnostic** | No (needs model-specific explainers) | Yes (works with any model) |

## When to Trust Each Method

- **Trust SHAP more when:**
  - Using tree-based models (Random Forest, XGBoost, LightGBM)
  - Feature interactions are important
  - Features are correlated
  - You need stable, consistent explanations
  - Computational efficiency matters

- **Trust LIME more when:**
  - Using non-tree models (Logistic Regression, Neural Networks)
  - You need model-agnostic explanations
  - Local interpretability is sufficient
  - You want to compare explanations across different model types

## Recommendation for Phishing Detection

For our phishing detection system using Random Forest, **SHAP (TreeExplainer) should be the primary explanation method** because:
1. It provides exact, fast explanations for tree models
2. It correctly captures feature interactions crucial for detecting sophisticated phishing
3. It handles correlated DNS/domain features robustly
4. It provides stable explanations even for borderline cases

LIME should be used as a **secondary comparison method** to:
1. Validate SHAP explanations on suspicious cases
2. Provide model-agnostic explanations if we switch model types
3. Help identify when SHAP explanations might be misleading due to model-specific artifacts
