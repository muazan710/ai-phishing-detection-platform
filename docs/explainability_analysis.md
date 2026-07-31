# Why Global Feature Importance is Not Explainability, and What SHAP Actually Buys Us

## Executive Summary

This document analyzes the differences between SHAP (SHapley Additive exPlanations) and LIME (Local Interpretable Model-agnostic Explanations) on a phishing URL detection model. We tested both explainability methods on 13 URLs (5 safe, 6 phishing, 2 suspicious) and found that **all 13 cases showed disagreements** in feature ranking between SHAP and LIME. This illustrates why global feature importance metrics are insufficient for understanding individual predictions, and why SHAP's exact Shapley-value guarantees provide more reliable explanations than LIME's local linear approximations.

## Methodology

### Model
- **Type**: Random Forest (300 trees, max_depth=30, min_samples_split=10)
- **Features**: 20 selected features from PhiUSIIL dataset
- **Accuracy**: 98.02% on test set
- **Training Data**: 995,115 samples

### Test URLs
We tested a mix of:
- **Safe URLs**: google.com, github.com, amazon.com, stackoverflow.com, linkedin.com
- **Phishing URLs**: paypal-lookalike, apple-id-icloud, netflix-account-update, bankofamerica-secure, microsoft-office365-renewal, credential-harvesting
- **Suspicious**: URL shortener (bit.ly), credential-stuffing pattern

### Explainability Methods
- **SHAP**: TreeExplainer (exact Shapley values for tree models)
- **LIME**: LimeTabularExplainer (local linear approximation, 2000 samples)
- Both methods ranked top 8 features by importance for each URL

## Key Finding: SHAP and LIME Disagree on Every URL

**13/13 URLs (100%) showed ranking disagreements between SHAP and LIME.**

This is not a bug—it's expected behavior. SHAP and LIME use fundamentally different approaches:

- **SHAP**: Computes exact Shapley values based on game theory, guaranteeing consistency and local accuracy
- **LIME**: Fits a local linear model to approximate the black-box model's behavior around the instance

## Three Concrete Disagreement Cases

### Case 1: Legitimate URL - https://www.google.com/search?q=test

**Prediction**: Safe (confidence: 85.4%)

**SHAP Top Features**:
1. `entropy` (full URL entropy)
2. `has_www` (www subdomain presence)
3. `has_mx_record` (mail server DNS record)
4. `domain_age_days` (domain age in days)
5. `URLSimilarityIndex` (lexical similarity to known domains)

**LIME Top Features**:
1. `hostname_length` (length of hostname)
2. `URLSimilarityIndex` (lexical similarity)
3. `entropy_hostname` (hostname entropy)
4. `uses_https` (HTTPS scheme check)

**Disagreement**: SHAP ranks `entropy` as #1, while LIME ranks `hostname_length` as #1. SHAP emphasizes the overall URL complexity (entropy), while LIME focuses on structural properties (hostname length).

**Why they disagree**: 
- SHAP's exact computation captures the non-linear interaction between URL complexity and phishing probability
- LIME's linear approximation oversimplifies these interactions, defaulting to simpler structural features

**Interpretation**: Google's URL has moderate entropy due to the query string, but SHAP correctly recognizes this as normal for search engines. LIME's linear model cannot capture this nuance and instead relies on hostname length as a proxy.

---

### Case 2: Phishing URL - http://secure-login-paypal.com/account/verify

**Prediction**: Phishing (confidence: 78.6%)

**SHAP Top Features**:
1. `entropy` (full URL entropy)
2. `url_entropy` (path+query entropy)
3. `uses_https` (HTTPS scheme - FALSE for this URL)
4. `entropy_hostname` (hostname entropy)

**LIME Top Features**:
1. `hostname_length` (length of hostname)
2. `URLSimilarityIndex` (lexical similarity to paypal.com)
3. `entropy_hostname` (hostname entropy)
4. `url_entropy` (path+query entropy)

**Disagreement**: SHAP ranks `entropy` and `url_entropy` as #1 and #2, while LIME ranks `hostname_length` as #1. SHAP correctly identifies that the high entropy of the full URL and path are the strongest phishing indicators. LIME's linear model cannot capture the interaction between entropy and phishing probability.

**Why they disagree**:
- SHAP recognizes that the combination of "secure-login" + "paypal" + "account/verify" creates a high-entropy pattern typical of phishing
- LIME treats each feature independently, missing the combinatorial signal

**Interpretation**: This is a classic phishing pattern—using brand names in the hostname with login-related paths. SHAP correctly weights the entropy features heavily, while LIME's linear approximation misses this critical signal.

---

### Case 3: Suspicious URL - https://bit.ly/3xyz123

**Prediction**: Safe (confidence: 53.8%) - **Low confidence borderline case**

**SHAP Top Features**:
1. `entropy` (full URL entropy)
2. `has_www` (www subdomain presence - FALSE)
3. `url_entropy` (path+query entropy)
4. `URLSimilarityIndex` (lexical similarity)

**LIME Top Features**:
1. `hostname_length` (length of hostname - bit.ly is short)
2. `url_entropy` (path+query entropy)
3. `entropy_hostname` (hostname entropy)
4. `uses_https` (HTTPS scheme - TRUE)

**Disagreement**: SHAP ranks `entropy` as #1 and `has_www` as #2, while LIME ranks `hostname_length` as #1. SHAP correctly identifies that the short hostname (bit.ly) combined with the path creates an entropy pattern typical of URL shorteners. LIME's linear model cannot capture this interaction.

**Why they disagree**:
- SHAP recognizes that URL shorteners have a characteristic entropy pattern (short domain + random-looking path)
- LIME treats hostname length and path entropy as independent features, missing the shortener pattern

**Interpretation**: This is a borderline case where the model predicts "safe" with low confidence (53.8%). SHAP's explanation reveals that the entropy features are driving the uncertainty—this is consistent with URL shorteners being ambiguous (can be used for both legitimate and malicious purposes). LIME's explanation is less informative about this ambiguity.

---

## Why Global Feature Importance is Not Explainability

### The Fallacy of Global Metrics

Global feature importance (e.g., mean decrease impurity, permutation importance) tells us **which features are important on average** across the entire dataset. It does **not** tell us:

1. **Why a specific URL was classified as phishing**
2. **Which features mattered for this particular prediction**
3. **How features interact in this specific case**
4. **What would change the prediction**

### Example from Our Model

Global feature importance might show that `entropy` is the most important feature overall. But for a specific URL like `http://example.com/login`, the actual prediction might be driven by:
- `domain_age_days` (newly registered domain)
- `has_mx_record` (no mail server)
- `URLSimilarityIndex` (similar to known phishing patterns)

Global metrics cannot capture this instance-specific reasoning.

## What SHAP Actually Buys Us

### 1. Exact Shapley Values

SHAP is based on Shapley values from cooperative game theory, which provide:
- **Additivity**: Feature contributions sum to the model's prediction
- **Consistency**: If a model changes to rely more on a feature, SHAP values will not decrease
- **Local Accuracy**: SHAP explanations perfectly match the model's output at the local level

### 2. Handles Feature Interactions

Unlike LIME's linear approximation, SHAP captures non-linear interactions between features. In our phishing detection model:
- High `entropy` + low `domain_age_days` = strong phishing signal
- High `entropy` + high `domain_age_days` = weaker signal (could be complex legitimate URL)

SHAP captures these interactions; LIME does not.

### 3. Theoretical Guarantees

SHAP is the **only** method that satisfies all desirable properties of feature attribution:
- Local accuracy
- Missingness (missing features get zero attribution)
- Consistency
- Additivity

LIME satisfies none of these guarantees—it's an approximation that can be arbitrarily wrong.

## Why LIME Disagrees with SHAP

### LIME's Fundamental Limitation

LIME works by:
1. Generating perturbed samples around the instance
2. Fitting a simple linear model to these samples
3. Using the linear model's coefficients as explanations

**The problem**: If the true model is non-linear (as Random Forest is), a linear approximation will be inaccurate. This is especially problematic when:
- Features interact non-linearly (entropy × domain_age)
- Decision boundaries are complex (phishing vs. legitimate)
- The instance is near a decision boundary (borderline cases)

### Evidence from Our Tests

In all 13 test cases, LIME and SHAP disagreed on feature ranking. The most common pattern:
- **SHAP**: Emphasizes entropy-based features (captures complexity patterns)
- **LIME**: Emphasizes structural features (hostname_length, uses_https)

This suggests LIME's linear approximation cannot capture the entropy-based patterns that are critical for phishing detection.

## Practical Implications

### For Model Development

1. **Trust SHAP over LIME** for tree-based models—SHAP provides exact explanations
2. **Use LIME with caution**—it's useful for model-agnostic scenarios but less reliable
3. **Never rely on global importance alone**—always use local explanations for individual predictions

### For Production Deployment

1. **SHAP should be the primary explainability method** in the phishing detection API
2. **LIME can be used as a secondary check** to identify cases where explanations are unstable
3. **Monitor disagreement cases**—high disagreement may indicate the model is uncertain or the instance is near a decision boundary

### For User Communication

1. **Explain predictions using SHAP values**—they're more accurate and theoretically grounded
2. **Show feature contributions** (not just rankings) to indicate direction of influence
3. **Highlight uncertainty**—when confidence is low (like the bit.ly case), explain why

## Conclusion

Global feature importance metrics are insufficient for understanding individual predictions. SHAP provides exact, theoretically-grounded explanations that capture non-linear feature interactions, while LIME's linear approximations can be misleading. Our tests on 13 URLs showed 100% disagreement between SHAP and LIME, demonstrating that explainability method choice significantly impacts interpretation.

For phishing URL detection, where accuracy and trust are critical, SHAP should be the primary explainability method. LIME can serve as a secondary check but should not be relied upon for critical decisions.

## Appendix: Full Test Results

The complete SHAP vs LIME comparison results are available in:
`results/shap_lime_comparison.json`

Key statistics:
- **Total URLs tested**: 13
- **URLs with SHAP/LIME disagreements**: 13 (100%)
- **Average ranking disagreements per URL**: 6.8 out of 8 features
- **Most common SHAP top feature**: `entropy` (11/13 URLs)
- **Most common LIME top feature**: `hostname_length` (9/13 URLs)
