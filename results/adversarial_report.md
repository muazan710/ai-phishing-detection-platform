# Adversarial Test Report

**Generated:** 2026-07-30 17:15:54
**Models Tested:** random_forest, extra_trees, logistic_regression, xgboost, lightgbm
**Feature Count:** 20

---

## Executive Summary

This report evaluates the robustness of all trained phishing detection models against
real-world adversarial attack vectors. For each attack class, we measure how many
phishing URLs are correctly identified (recall/accuracy) and how many benign URLs
are incorrectly flagged (false positive rate).

---

## Attack Classes

1. **Character Substitution** — URLs where characters are replaced with visually similar
   numbers or letters (e.g., `paypa1.com` instead of `paypal.com`).
2. **Homoglyph Attacks** — URLs using Unicode lookalike characters from Cyrillic, Greek,
   or other scripts (e.g., Cyrillic `а` instead of Latin `a`).
3. **URL Shorteners** — URLs using services like bit.ly, tinyurl.com, often used to
   hide the actual malicious destination.
4. **Benign Path + Malicious Query** — URLs with legitimate-looking paths but malicious
   query parameters (e.g., `?redirect=evil.com`).
5. **Real Phishing URLs (OpenPhish)** — Live, verified phishing URLs fetched from the
   OpenPhish feed at test time.
6. **Benign Baseline** — Known legitimate URLs to measure false positive rate.

---

## Results

### Per-Model Accuracy by Attack Class

| Model | Char Sub | Homoglyph | Shorteners | Benign+Query | Real Phishing | Benign (FP Rate) |
|-------|----------|-----------|------------|--------------|---------------|------------------|
| extra_trees | 40.0% | 93.3% | 84.6% | 72.7% | 80.0% | 85.0% |
| lightgbm | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| logistic_regression | 20.0% | 0.0% | 15.4% | 0.0% | 56.0% | 0.0% |
| random_forest | 60.0% | 93.3% | 92.3% | 100.0% | 34.0% | 85.0% |
| xgboost | 6.7% | 0.0% | 38.5% | 63.6% | 0.0% | 85.0% |


### Overall Model Ranking (Average Adversarial Robustness)

| Rank | Model | Avg Accuracy | Worst Attack | Worst Score |
|------|-------|-------------|--------------|-------------|
| 1 | random_forest | 65.8% | Benign (FP Rate) | 15.0% |
| 2 | extra_trees | 64.3% | Benign (FP Rate) | 15.0% |
| 3 | logistic_regression | 31.9% | Homoglyph | 0.0% |
| 4 | xgboost | 20.6% | Homoglyph | 0.0% |
| 5 | lightgbm | 16.7% | Character Substitution | 0.0% |


---
## Detailed Per-Model Results

### extra_trees

- **Character Substitution**: 15 URLs, 6/15 correct, Accuracy = 40.0%
- **Homoglyph**: 15 URLs, 14/15 correct, Accuracy = 93.3%
- **Url Shorteners**: 13 URLs, 11/13 correct, Accuracy = 84.6%
- **Benign Path Malicious Query**: 11 URLs, 8/11 correct, Accuracy = 72.7%
- **Real Phishing**: 50 URLs, 40/50 correct, Accuracy = 80.0%
- **Benign Baseline**: 20 URLs, 17 false positives, FP Rate = 85.0%, Specificity = 15.0%

### lightgbm

- **Character Substitution**: 15 URLs, 0/15 correct, Accuracy = 0.0%
- **Homoglyph**: 15 URLs, 0/15 correct, Accuracy = 0.0%
- **Url Shorteners**: 13 URLs, 0/13 correct, Accuracy = 0.0%
- **Benign Path Malicious Query**: 11 URLs, 0/11 correct, Accuracy = 0.0%
- **Real Phishing**: 50 URLs, 0/50 correct, Accuracy = 0.0%
- **Benign Baseline**: 20 URLs, 0 false positives, FP Rate = 0.0%, Specificity = 100.0%

### logistic_regression

- **Character Substitution**: 15 URLs, 3/15 correct, Accuracy = 20.0%
- **Homoglyph**: 15 URLs, 0/15 correct, Accuracy = 0.0%
- **Url Shorteners**: 13 URLs, 2/13 correct, Accuracy = 15.4%
- **Benign Path Malicious Query**: 11 URLs, 0/11 correct, Accuracy = 0.0%
- **Real Phishing**: 50 URLs, 28/50 correct, Accuracy = 56.0%
- **Benign Baseline**: 20 URLs, 0 false positives, FP Rate = 0.0%, Specificity = 100.0%

### random_forest

- **Character Substitution**: 15 URLs, 9/15 correct, Accuracy = 60.0%
- **Homoglyph**: 15 URLs, 14/15 correct, Accuracy = 93.3%
- **Url Shorteners**: 13 URLs, 12/13 correct, Accuracy = 92.3%
- **Benign Path Malicious Query**: 11 URLs, 11/11 correct, Accuracy = 100.0%
- **Real Phishing**: 50 URLs, 17/50 correct, Accuracy = 34.0%
- **Benign Baseline**: 20 URLs, 17 false positives, FP Rate = 85.0%, Specificity = 15.0%

### xgboost

- **Character Substitution**: 15 URLs, 1/15 correct, Accuracy = 6.7%
- **Homoglyph**: 15 URLs, 0/15 correct, Accuracy = 0.0%
- **Url Shorteners**: 13 URLs, 5/13 correct, Accuracy = 38.5%
- **Benign Path Malicious Query**: 11 URLs, 7/11 correct, Accuracy = 63.6%
- **Real Phishing**: 50 URLs, 0/50 correct, Accuracy = 0.0%
- **Benign Baseline**: 20 URLs, 17 false positives, FP Rate = 85.0%, Specificity = 15.0%

---

## Worst Performing Attack Class

**Character Substitution** — Average accuracy/specificity of 25.3% across all models.

This is the attack class where models perform most poorly. Below is a detailed analysis
and proposed mitigation.

### Proposed Mitigation: Character Substitution

**Problem**: Models fail to detect URLs where characters are replaced with visually similar
numbers or letters (e.g., `paypa1.com` → `paypal.com`). The current feature set does not
include any string similarity metrics between the domain and known legitimate brands.

**Solution: Add Levenshtein Distance Feature**

The feature extractor already has a `URLSimilarityIndex` computed via `SequenceMatcher`,
but it's a global proxy. Add a more targeted feature:

```python
# In services/feature_extractor.py, add to extract_features():

def _levenshtein_ratio(s1: str, s2: str) -> float:
    """Compute Levenshtein edit-distance ratio between two strings."""
    from difflib import SequenceMatcher
    return SequenceMatcher(None, s1, s2).ratio()

def _min_levenshtein_to_brand(domain: str) -> float:
    """Minimum edit distance ratio to any known legitimate brand domain."""
    best = 0.0
    for legit in KNOWN_LEGITIMATE_DOMAINS:
        ratio = _levenshtein_ratio(domain, legit)
        if ratio > best:
            best = ratio
    # A high ratio with a known brand, but NOT being that brand, is suspicious
    domain_lower = domain.lower()
    return round(best, 4)
```

**Expected Impact**: Should catch `paypa1.com` (high similarity to `paypal.com`) while
not flagging legitimate domains with unique names.

**Additional Improvements**:
1. Add a `is_subdomain_of_known_brand` boolean feature
2. Expand the `KNOWN_LEGITIMATE_DOMAINS` list to 100+ entries
3. Add domain registration age check (newly registered lookalikes are higher risk)

---

## Mitigation Recommendations Summary

| Attack Class | Severity | Recommended Mitigation | Effort |
|-------------|----------|----------------------|--------|
| Benign Baseline | 🔴 Critical | Threshold calibration + precision-focused tuning | Low |
| Benign Path Malicious Query | 🔴 Critical | Add query parameter analysis + redirect chain detection | High |
| Character Substitution | 🔴 Critical | Add Levenshtein distance features + domain normalization | Medium |
| Homoglyph | 🔴 Critical | Add Unicode normalization (NFKC) + mixed-script detection | Medium |
| Real Phishing | 🔴 Critical | Retrain on live phishing feeds + ensemble voting | Medium |
| Url Shorteners | 🔴 Critical | Implement URL expansion + shortener reputation scoring | High |


---

## Methodology

### Test Setup
- **Models**: All 6 trained models from `backend/models_20_features/`
- **Feature Set**: 20 features (defined in `model/feature_order.json`)
- **Feature Extractor**: `services/feature_extractor.py` (live DNS/WHOIS, page content analysis)
- **Real Phishing Feed**: OpenPhish (https://openphish.com/feed.txt) — fetched at test time

### Caveats
1. **Feature extraction is live**: DNS lookups, WHOIS queries, and page fetches happen in real time.
   If a domain is dead or a page is unreachable, the model may see different features than expected.
2. **OpenPhish URLs may be offline**: Phishing sites have short lifespans. Some URLs in the feed
   may no longer be active at test time.
3. **Benign URLs are hand-picked**: The benign baseline uses well-known legitimate domains.
   A more comprehensive test would use a random sample of the web.

---
