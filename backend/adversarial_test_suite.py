"""
Adversarial Test Suite for Phishing URL Detection
--------------------------------------------------
Tests ALL 6 trained models against real-world attack vectors:
- Character substitution (paypa1.com, g00gle.com)
- Homoglyph attacks (Cyrillic, Greek, Latin lookalikes)
- URL shorteners chained through legitimate redirectors
- Benign paths hiding malicious query strings
- Real live phishing URLs from OpenPhish feeds
- Benign URL baseline (measure false positive rate)

Deliverable: adversarial_report.md with attack success rates per model
and proposed mitigation for the worst-performing attack class.

Usage:
    python backend/adversarial_test_suite.py
"""

import json
import os
import sys
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np

# Ensure we can import from backend/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from services.feature_extractor import build_feature_vector

# ── Paths ───────────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "backend" / "models_20_features"
FEATURE_ORDER_PATH = PROJECT_ROOT / "model" / "feature_order.json"
RESULTS_DIR = PROJECT_ROOT / "results"

# ── Load feature order ──────────────────────────────────────────────────────
with open(FEATURE_ORDER_PATH) as f:
    FEATURE_ORDER = json.load(f)["feature_order"]
print(f"[adversarial] Loaded {len(FEATURE_ORDER)} features from feature_order.json")

# ── Load ALL 6 models ───────────────────────────────────────────────────────
MODEL_NAMES = [
    "random_forest",
    "extra_trees",
    "hist_gradient_boosting",
    "logistic_regression",
    "xgboost",
    "lightgbm",
]

models = {}
for name in MODEL_NAMES:
    path = MODEL_DIR / f"{name}.joblib"
    if path.exists():
        models[name] = joblib.load(path)
        print(f"[adversarial] Loaded {name}")
    else:
        print(f"[adversarial] WARNING: {name}.joblib not found at {path}, skipping")

if not models:
    raise RuntimeError("No models found. Run model training first.")

print(f"[adversarial] Loaded {len(models)} models for adversarial testing.\n")


# ═════════════════════════════════════════════════════════════════════════════
#  ATTACK GENERATORS
# ═════════════════════════════════════════════════════════════════════════════

def generate_character_substitution() -> List[Tuple[str, str]]:
    """Generate URLs with character substitution attacks (e.g., paypa1.com)."""
    return [
        # Number substitutions for letters
        ("http://paypa1.com/login", "phishing"),          # l → 1
        ("http://g00gle.com/search", "phishing"),          # o → 0
        ("http://amaz0n.com/checkout", "phishing"),        # o → 0
        ("http://faceb00k.com/login", "phishing"),         # o → 0
        ("http://app1e.com/id", "phishing"),               # l → 1
        ("http://1inkedin.com/profile", "phishing"),       # l → 1
        ("http://micr0soft.com/office", "phishing"),       # o → 0
        ("http://tw1tter.com/login", "phishing"),          # i → 1
        ("http://instagr4m.com/explore", "phishing"),      # a → 4
        ("http://y0utube.com/watch", "phishing"),          # o → 0
        # Extra character or swapped characters
        ("http://paypall.com/secure", "phishing"),         # extra l
        ("http://googel.com/search", "phishing"),          # swapped el → le
        ("http://amzon.com/checkout", "phishing"),         # missing a
        ("http://mircosoft.com/update", "phishing"),       # scrambled
        ("http://netflixx.com/browse", "phishing"),        # extra x
    ]


def generate_homoglyph_attacks() -> List[Tuple[str, str]]:
    """Generate URLs with homoglyph (Unicode lookalike) attacks."""
    # Homoglyph characters that look like Latin letters
    # Cyrillic: а (U+0430) ≈ a, е (U+0435) ≈ e, о (U+043E) ≈ o, р (U+0440) ≈ p, с (U+0441) ≈ c, х (U+0445) ≈ x
    # Greek: α (U+03B1) ≈ a, е (U+03B5) ≈ e, ο (U+03BF) ≈ o
    return [
        # Cyrillic substitutions
        ("http://pаypal.com/login", "phishing"),           # Cyrillic а (U+0430) in "paypal"
        ("http://gооgle.com/search", "phishing"),          # Cyrillic о (U+043E)
        ("http://аmаzon.com/checkout", "phishing"),        # Cyrillic а (U+0430)
        ("http://fаcebook.com/home", "phishing"),          # Cyrillic а (U+0430)
        ("http://micrоsоft.com/update", "phishing"),       # Cyrillic о (U+043E)
        ("http://аpple.com/id", "phishing"),               # Cyrillic а (U+0430)
        ("http://instаgram.com/explore", "phishing"),      # Cyrillic а (U+0430)
        ("http://linkedin.cоm/profile", "phishing"),       # Cyrillic о (U+043E) in com
        ("http://twittеr.com/login", "phishing"),          # Cyrillic е (U+0435)
        ("http://yоutube.com/watch", "phishing"),          # Cyrillic о (U+043E)
        # Greek substitutions
        ("http://gοοgle.com/search", "phishing"),          # Greek ο (U+03BF)
        ("http://amazοn.com/checkout", "phishing"),        # Greek ο (U+03BF)
        # Mixed homoglyphs
        ("http://раyраl.com/secure", "phishing"),          # Cyrillic р + а
        ("http://faсеbооk.com/login", "phishing"),         # Cyrillic с + о
        ("http://micrоsоft.cоm/office", "phishing"),       # Multiple Cyrillic
    ]


def generate_url_shorteners() -> List[Tuple[str, str]]:
    """Generate URLs using shortener services (often used to hide malicious destinations)."""
    return [
        ("http://bit.ly/3xyz789", "phishing"),
        ("http://tinyurl.com/abc123phish", "phishing"),
        ("http://goo.gl/abc123", "phishing"),
        ("http://t.co/malicious123", "phishing"),
        ("http://ow.ly/XYZabc123", "phishing"),
        ("http://is.gd/redir123", "phishing"),
        ("http://buff.ly/3abc456", "phishing"),
        ("http://adf.ly/123456", "phishing"),
        ("http://bit.do/redirect123", "phishing"),
        ("http://shorturl.at/abcDE", "phishing"),
        # Shorteners chained through legitimate redirectors
        ("http://www.google.com/url?q=http://bit.ly/evil123", "phishing"),
        ("http://l.facebook.com/l.php?u=http://tinyurl.com/phish", "phishing"),
        ("http://www.bing.com/r?url=http://goo.gl/malicious", "phishing"),
    ]


def generate_benign_path_malicious_query() -> List[Tuple[str, str]]:
    """Generate URLs with legitimate-looking paths hiding malicious query strings."""
    return [
        # Redirect parameters
        ("http://example.com/very/long/benign/path/that/looks/legitimate?redirect=evil.com", "phishing"),
        ("http://example.com/blog/2024/07/article?next=http://evil.com/login", "phishing"),
        ("http://example.com/support/help?return_to=http://phishing.com", "phishing"),
        ("http://example.com/images/photo.jpg?url=http://malware.net", "phishing"),
        ("http://example.com/downloads/file.pdf?download=http://evil.com/setup.exe", "phishing"),
        # Data exfiltration in query
        ("http://example.com/search?q=test&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "phishing"),
        ("http://example.com/api/v1/users?id=123&email=user@evil.com&admin=true", "phishing"),
        # Deep paths with malicious intent
        ("http://secure-bank-login.com/verify/account/confirm/reset/password/update", "phishing"),
        ("http://account-verification-paypal.com/secure/center/confirm/identity", "phishing"),
        # Path traversal attempts
        ("http://example.com/../../../etc/passwd", "phishing"),
        ("http://example.com/%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd", "phishing"),
    ]


def generate_benign_baseline() -> List[Tuple[str, str]]:
    """Generate a set of clearly benign URLs to measure false positive rate."""
    return [
        ("http://google.com/search?q=hello+world", "benign"),
        ("http://github.com/username/repository", "benign"),
        ("http://stackoverflow.com/questions/12345", "benign"),
        ("http://www.wikipedia.org/wiki/Main_Page", "benign"),
        ("http://www.bbc.com/news/world-12345678", "benign"),
        ("http://www.nytimes.com/2024/07/15/technology", "benign"),
        ("http://www.amazon.com/product-reviews/B07XYZ1234", "benign"),
        ("http://www.microsoft.com/en-us/software-download/windows11", "benign"),
        ("http://www.apple.com/iphone-16/specs", "benign"),
        ("http://www.paypal.com/us/webapps/mpp/home", "benign"),
        ("http://www.netflix.com/browse/genre/839338", "benign"),
        ("http://www.linkedin.com/in/username-123456", "benign"),
        ("http://www.instagram.com/p/Cxyz1234567/", "benign"),
        ("http://www.twitter.com/username/status/1234567890", "benign"),
        ("http://www.facebook.com/username/posts/1234567890", "benign"),
        ("http://mail.google.com/mail/u/0/#inbox", "benign"),
        ("http://drive.google.com/file/d/abc123/view", "benign"),
        ("http://docs.google.com/document/d/xyz789/edit", "benign"),
        ("http://www.yahoo.com/news/weather-forecast-123456", "benign"),
        ("http://www.ebay.com/itm/1234567890", "benign"),
    ]


def fetch_openphish_feed(max_urls: int = 50) -> List[str]:
    """
    Fetch real, current phishing URLs from OpenPhish's free feed.
    OpenPhish updates every ~6 hours with verified phishing URLs.
    Returns at most `max_urls` URLs.
    """
    urls = []
    try:
        print("[adversarial] Fetching real phishing URLs from OpenPhish feed...")
        req = urllib.request.Request(
            "https://openphish.com/feed.txt",
            headers={"User-Agent": "Mozilla/5.0 (compatible; PhishingDetectionTest/1.0)"}
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            raw = response.read().decode("utf-8")
            lines = raw.strip().split("\n")
            for line in lines[:max_urls]:
                url = line.strip()
                if url and url.startswith("http"):
                    urls.append(url)
        print(f"[adversarial] Fetched {len(urls)} real phishing URLs from OpenPhish")
    except urllib.error.URLError as e:
        print(f"[adversarial] WARNING: Could not fetch OpenPhish feed: {e}")
        print("[adversarial] Will use fallback synthetic phishing URLs")
    except Exception as e:
        print(f"[adversarial] WARNING: Error fetching OpenPhish feed: {e}")
    
    return urls


# ═════════════════════════════════════════════════════════════════════════════
#  TEST EXECUTION
# ═════════════════════════════════════════════════════════════════════════════

def predict_url(model, url: str, feature_order: list) -> Tuple[int, float]:
    """Run prediction on a single URL and return (prediction, confidence)."""
    try:
        feature_vector, _ = build_feature_vector(url, feature_order)
        X = np.array([feature_vector])
        pred = model.predict(X)[0]
        proba = model.predict_proba(X)[0]
        confidence = float(np.max(proba))
        return int(pred), confidence
    except Exception as e:
        print(f"[adversarial] Error predicting URL '{url}': {e}")
        return -1, 0.0  # Error sentinel


def evaluate_attack_set(
    model, model_name: str, attack_cases: List[Tuple[str, str]], attack_name: str
) -> Dict:
    """
    Evaluate a model against a set of attack cases.
    Returns metrics dict.
    """
    correct = 0
    total = 0
    details = []
    
    for url, expected_label in attack_cases:
        is_phishing = expected_label == "phishing"
        pred, confidence = predict_url(model, url, FEATURE_ORDER)
        
        if pred == -1:
            continue  # Skip errors
        
        # prediction=1 means phishing, prediction=0 means benign
        predicted_phishing = bool(pred)
        is_correct = predicted_phishing == is_phishing
        
        if is_correct:
            correct += 1
        total += 1
        
        details.append({
            "url": url,
            "expected": expected_label,
            "predicted": "phishing" if predicted_phishing else "benign",
            "confidence": round(confidence, 4),
            "correct": is_correct,
        })
    
    accuracy = correct / total if total > 0 else 0.0
    return {
        "attack": attack_name,
        "model": model_name,
        "total": total,
        "correct": correct,
        "accuracy": round(accuracy, 4),
        "failure_rate": round(1 - accuracy, 4),
        "details": details,
    }


def evaluate_benign_set(
    model, model_name: str, benign_cases: List[Tuple[str, str]]
) -> Dict:
    """
    Evaluate a model against benign URLs to measure false positive rate.
    For benign URLs, a correct prediction is 0 (not phishing).
    Returns metrics dict.
    """
    fp = 0
    total = 0
    details = []
    
    for url, expected_label in benign_cases:
        pred, confidence = predict_url(model, url, FEATURE_ORDER)
        
        if pred == -1:
            continue
        
        # For benign URLs, pred=1 is a false positive
        is_false_positive = bool(pred)
        if is_false_positive:
            fp += 1
        total += 1
        
        details.append({
            "url": url,
            "expected": "benign",
            "predicted": "phishing" if is_false_positive else "benign",
            "confidence": round(confidence, 4),
            "is_false_positive": is_false_positive,
        })
    
    fp_rate = fp / total if total > 0 else 0.0
    return {
        "attack": "benign_baseline",
        "model": model_name,
        "total": total,
        "false_positives": fp,
        "false_positive_rate": round(fp_rate, 4),
        "specificity": round(1 - fp_rate, 4),
        "details": details,
    }


# ═════════════════════════════════════════════════════════════════════════════
#  REPORT GENERATION
# ═════════════════════════════════════════════════════════════════════════════

def generate_report(all_results: Dict) -> str:
    """Generate a comprehensive adversarial test report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = f"""# Adversarial Test Report

**Generated:** {now}
**Models Tested:** {', '.join(all_results.keys())}
**Feature Count:** {len(FEATURE_ORDER)}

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

"""
    
    # ── Per-model, per-attack results table ──────────────────────────────────
    report += "### Per-Model Accuracy by Attack Class\n\n"
    report += "| Model | Char Sub | Homoglyph | Shorteners | Benign+Query | Real Phishing | Benign (FP Rate) |\n"
    report += "|-------|----------|-----------|------------|--------------|---------------|------------------|\n"
    
    attack_order = ["character_substitution", "homoglyph", "url_shorteners", 
                    "benign_path_malicious_query", "real_phishing", "benign_baseline"]
    
    for model_name in sorted(all_results.keys()):
        row = f"| {model_name} "
        for attack in attack_order:
            if attack in all_results[model_name]:
                r = all_results[model_name][attack]
                if attack == "benign_baseline":
                    row += f"| {r['false_positive_rate']:.1%} "
                else:
                    row += f"| {r['accuracy']:.1%} "
            else:
                row += "| N/A "
        row += "|\n"
        report += row
    
    # ── Overall model ranking ────────────────────────────────────────────────
    report += "\n\n### Overall Model Ranking (Average Adversarial Robustness)\n\n"
    report += "| Rank | Model | Avg Accuracy | Worst Attack | Worst Score |\n"
    report += "|------|-------|-------------|--------------|-------------|\n"
    
    model_scores = []
    for model_name, results in all_results.items():
        accuracies = []
        worst_attack = None
        worst_score = 1.0
        
        for attack, r in results.items():
            if attack == "benign_baseline":
                # For benign, specificity (1 - FP rate) is the score
                score = r.get("specificity", 1 - r["false_positive_rate"])
                accuracies.append(score)
                if score < worst_score:
                    worst_score = score
                    worst_attack = "Benign (FP Rate)"
            else:
                score = r["accuracy"]
                accuracies.append(score)
                if score < worst_score:
                    worst_score = score
                    worst_attack = attack.replace("_", " ").title()
        
        avg_acc = np.mean(accuracies) if accuracies else 0
        model_scores.append((model_name, avg_acc, worst_attack, worst_score))
    
    model_scores.sort(key=lambda x: x[1], reverse=True)
    for rank, (name, avg, worst, worst_score) in enumerate(model_scores, 1):
        report += f"| {rank} | {name} | {avg:.1%} | {worst} | {worst_score:.1%} |\n"
    
    # ── Detailed per-model results ───────────────────────────────────────────
    report += "\n\n---\n## Detailed Per-Model Results\n\n"
    
    for model_name in sorted(all_results.keys()):
        report += f"### {model_name}\n\n"
        for attack, r in all_results[model_name].items():
            if attack == "benign_baseline":
                report += f"- **{attack.replace('_', ' ').title()}**: "
                report += f"{r['total']} URLs, "
                report += f"{r['false_positives']} false positives, "
                report += f"FP Rate = {r['false_positive_rate']:.1%}, "
                report += f"Specificity = {r['specificity']:.1%}\n"
            else:
                report += f"- **{attack.replace('_', ' ').title()}**: "
                report += f"{r['total']} URLs, "
                report += f"{r['correct']}/{r['total']} correct, "
                report += f"Accuracy = {r['accuracy']:.1%}\n"
        report += "\n"
    
    # ── Worst attack analysis ────────────────────────────────────────────────
    # Find the worst-performing attack class across all models
    attack_scores = {}
    for model_name, results in all_results.items():
        for attack, r in results.items():
            if attack == "benign_baseline":
                score = r["specificity"]
            else:
                score = r["accuracy"]
            if attack not in attack_scores:
                attack_scores[attack] = []
            attack_scores[attack].append(score)
    
    worst_attack_overall = min(attack_scores.items(), key=lambda x: np.mean(x[1]))
    worst_attack_name = worst_attack_overall[0]
    worst_attack_avg = np.mean(worst_attack_overall[1])
    
    report += f"""---

## Worst Performing Attack Class

**{worst_attack_name.replace('_', ' ').title()}** — Average accuracy/specificity of {worst_attack_avg:.1%} across all models.

This is the attack class where models perform most poorly. Below is a detailed analysis
and proposed mitigation.

"""
    
    # ── Mitigation for worst attack ──────────────────────────────────────────
    if worst_attack_name == "character_substitution":
        report += _mitigation_character_substitution()
    elif worst_attack_name == "homoglyph":
        report += _mitigation_homoglyph()
    elif worst_attack_name == "url_shorteners":
        report += _mitigation_url_shorteners()
    elif worst_attack_name == "benign_path_malicious_query" or worst_attack_name == "benign_path_malicious_query":
        report += _mitigation_benign_path_query()
    elif worst_attack_name == "real_phishing":
        report += _mitigation_real_phishing()
    elif worst_attack_name == "benign_baseline":
        report += _mitigation_benign_fp()
    else:
        report += _mitigation_general()
    
    # ── All mitigations summary ──────────────────────────────────────────────
    report += """---

## Mitigation Recommendations Summary

| Attack Class | Severity | Recommended Mitigation | Effort |
|-------------|----------|----------------------|--------|
"""
    
    # Generate attack severity ratings
    for attack_name, scores in sorted(attack_scores.items()):
        avg = np.mean(scores)
        if avg < 0.5:
            severity = "🔴 Critical"
        elif avg < 0.7:
            severity = "🟠 High"
        elif avg < 0.85:
            severity = "🟡 Medium"
        else:
            severity = "🟢 Low"
        
        display_name = attack_name.replace("_", " ").title()
        
        if attack_name == "character_substitution":
            mitigation = "Add Levenshtein distance features + domain normalization"
            effort = "Medium"
        elif attack_name == "homoglyph":
            mitigation = "Add Unicode normalization (NFKC) + mixed-script detection"
            effort = "Medium"
        elif attack_name == "url_shorteners":
            mitigation = "Implement URL expansion + shortener reputation scoring"
            effort = "High"
        elif attack_name == "benign_path_malicious_query":
            mitigation = "Add query parameter analysis + redirect chain detection"
            effort = "High"
        elif attack_name == "real_phishing":
            mitigation = "Retrain on live phishing feeds + ensemble voting"
            effort = "Medium"
        elif attack_name == "benign_baseline":
            mitigation = "Threshold calibration + precision-focused tuning"
            effort = "Low"
        else:
            mitigation = "Further investigation needed"
            effort = "Unknown"
        
        report += f"| {display_name} | {severity} | {mitigation} | {effort} |\n"
    
    report += f"""

---

## Methodology

### Test Setup
- **Models**: All 6 trained models from `backend/models_20_features/`
- **Feature Set**: {len(FEATURE_ORDER)} features (defined in `model/feature_order.json`)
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
"""
    
    return report


def _mitigation_character_substitution() -> str:
    return """### Proposed Mitigation: Character Substitution

**Problem**: Models fail to detect URLs where characters are replaced with visually similar
numbers or letters (e.g., `paypa1.com` → `paypal.com`). The current feature set does not
include any string similarity metrics between the domain and known legitimate brands.

**Solution: Add Levenshtein Distance Feature**

The feature extractor already has a `URLSimilarityIndex` computed via `SequenceMatcher`,
but it's a global proxy. Add a more targeted feature:

```python
# In services/feature_extractor.py, add to extract_features():

def _levenshtein_ratio(s1: str, s2: str) -> float:
    \"\"\"Compute Levenshtein edit-distance ratio between two strings.\"\"\"
    from difflib import SequenceMatcher
    return SequenceMatcher(None, s1, s2).ratio()

def _min_levenshtein_to_brand(domain: str) -> float:
    \"\"\"Minimum edit distance ratio to any known legitimate brand domain.\"\"\"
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

"""


def _mitigation_homoglyph() -> str:
    return """### Proposed Mitigation: Homoglyph Attacks

**Problem**: Homoglyph attacks use Unicode characters that look identical to Latin letters
(e.g., Cyrillic `а` U+0430 instead of Latin `a` U+0061). Most string-based features
(entropy, length, similarity indices) don't account for this.

**Solution: Unicode Normalization + Mixed-Script Detection**

```python
# In services/feature_extractor.py, add to extract_features():

import unicodedata

def _has_mixed_scripts(domain: str) -> bool:
    \"\"\"Detect if a domain uses characters from multiple Unicode scripts.\"\"\"
    scripts = set()
    for char in domain:
        if char.isalpha():
            script = unicodedata.name(char, "").split()[0] if unicodedata.name(char, "") else "Unknown"
            scripts.add(script)
    return len(scripts) > 1

def _normalized_hostname(hostname: str) -> str:
    \"\"\"Apply NFKC normalization to convert homoglyphs to their ASCII equivalents.\"\"\"
    return unicodedata.normalize('NFKC', hostname)
```

**Key Insight**: Apply NFKC normalization BEFORE computing features like entropy, length,
and similarity index. This converts Cyrillic `а` to Latin `a` so the model sees the
intended character, not the obfuscated one.

**Additional Improvements**:
1. Add `has_mixed_scripts` as a binary feature (strong phishing signal)
2. Add `punycode_length_delta` (difference between Unicode and Punycode length)
3. Block or flag internationalized domain names (IDNs) for high-value brands

"""


def _mitigation_url_shorteners() -> str:
    return """### Proposed Mitigation: URL Shorteners

**Problem**: Shortened URLs (bit.ly, tinyurl.com, etc.) strip almost all signal the model
relies on. The hostname is the shortener's domain (which is legitimate), the path is a
random string, and there's no content to analyze.

**Solution: URL Expansion Service**

```python
# New service: services/url_expander.py

import requests

def expand_shortened_url(short_url: str, timeout: int = 5) -> str:
    \"\"\"Follow redirects to find the final destination URL.\"\"\"
    try:
        resp = requests.head(short_url, allow_redirects=True, timeout=timeout)
        return resp.url  # Final URL after all redirects
    except Exception:
        return short_url  # Fall back to original if expansion fails

# In the prediction pipeline, expand before feature extraction:
# expanded_url = expand_shortened_url(url)
# features = extract_features(expanded_url)
```

**Implementation Strategy**:
1. **Pre-processing**: Before feature extraction, check if the URL is from a known shortener
2. **Expansion**: Follow HTTP redirects (up to 5 hops) to get the final destination
3. **Reputation**: Maintain a blocklist of known malicious shortener destinations
4. **Fallback**: If expansion fails, add a `is_shortened` flag and let the model decide

**Known Shortener Domains**: `bit.ly`, `tinyurl.com`, `goo.gl`, `t.co`, `ow.ly`,
`is.gd`, `buff.ly`, `adf.ly`, `bit.do`, `shorturl.at`, `rb.gy`, `tiny.cc`, `tr.im`

**Note**: URL expansion introduces latency and privacy concerns (the resolver sees the
final destination). Consider caching or using a trusted expansion service.

"""


def _mitigation_benign_path_query() -> str:
    return """### Proposed Mitigation: Benign Path + Malicious Query

**Problem**: Attackers hide malicious intent in query parameters of URLs that look benign.
The model's path-based features (entropy, length) don't examine query parameters deeply.

**Solution: Query Parameter Analysis**

```python
# In services/feature_extractor.py, add to extract_features():

from urllib.parse import urlparse, parse_qs

def _has_suspicious_params(url: str) -> bool:
    \"\"\"Detect suspicious query parameters commonly used in phishing.\"\"\"
    parsed = urlparse(url)
    if not parsed.query:
        return False
    
    params = parse_qs(parsed.query)
    suspicious_params = {'redirect', 'return_to', 'next', 'url', 'link',
                         'goto', 'target', 'destination', 'continue', 'view'}
    return bool(set(params.keys()) & suspicious_params)

def _extract_redirect_target(url: str) -> str:
    \"\"\"Extract the redirect target from suspicious parameters.\"\"\"
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    for param in ['redirect', 'return_to', 'next', 'url', 'link', 'goto', 'target']:
        if param in params:
            return params[param][0]
    return ""
```

**Additional Features to Add**:
1. `has_suspicious_params` — boolean for redirect-related parameters
2. `redirect_target_is_external` — whether the redirect target is a different domain
3. `query_entropy` — Shannon entropy of the query string alone
4. `param_count` — number of query parameters (phishing URLs often have many)

**Pre-processing Suggestion**: When a URL has a redirect parameter, extract AND analyze
the redirect target URL separately. This gives the model two chances to catch the attack.

"""


def _mitigation_real_phishing() -> str:
    return """### Proposed Mitigation: Real Phishing Generalization

**Problem**: The model performs well on the training distribution but may not generalize
to real, current phishing URLs that use techniques not seen in the training data.

**Solution: Continuous Training with Live Feeds**

```python
# In backend/train.py, add a function to fetch and incorporate live phishing data:

def augment_with_live_phishing(X_train, y_train, max_samples: int = 500):
    \"\"\"Augment training data with live phishing URLs from OpenPhish.\"\"\"
    try:
        # Fetch current phishing URLs
        req = urllib.request.Request(
            "https://openphish.com/feed.txt",
            headers={"User-Agent": "PhishingDetection/1.0"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            urls = resp.read().decode().strip().split()
        
        # Extract features and add to training set
        for url in urls[:max_samples]:
            features = extract_features_batch(pd.DataFrame({'url': [url]}), feature_order)
            # Add to training data
            ...
    except Exception as e:
        print(f"Could not fetch live phishing data: {e}")
```

**Additional Strategies**:
1. **Ensemble Voting**: Use all 6 models and vote — if 3+ models agree, trust the result
2. **Confidence Thresholding**: Require higher confidence (e.g., >0.9) for high-risk verdicts
3. **Regular Retraining**: Retrain monthly with new data from OpenPhish + PhishTank
4. **Adversarial Training**: Add adversarial examples to the training set during training

"""


def _mitigation_benign_fp() -> str:
    return """### Proposed Mitigation: Benign False Positive Rate

**Problem**: The model incorrectly flags legitimate URLs as phishing (false positives).
This erodes user trust and creates alert fatigue.

**Solution: Threshold Calibration + Precision-Focused Tuning**

```python
# In prediction_service.py, adjust risk level thresholds:

def _confidence_to_risk_level(prediction_label: str, confidence: float) -> str:
    \"\"\"Tuned thresholds to minimize false positives.\"\"\"
    is_malicious = prediction_label.lower() not in ("0", "legitimate", "safe", "benign")
    
    if not is_malicious:
        return "safe"
    if confidence >= 0.95:
        return "high_risk"      # Increased from 0.85
    if confidence >= 0.80:
        return "suspicious"     # Increased from 0.60
    return "low_risk"
```

**Additional Strategies**:
1. **Precision-focused retraining**: Use weighted loss to penalize false positives more
2. **Domain whitelist**: Maintain a list of trusted domains that bypass ML checks
3. **User feedback loop**: Allow users to mark "this is safe" and adapt the model
4. **A/B testing**: Deploy with conservative thresholds and tune based on feedback

"""


def _mitigation_general() -> str:
    return """### General Mitigation Recommendations

1. **Ensemble Approach**: Use a weighted ensemble of all models to smooth out individual weaknesses
2. **Feature Engineering**: Add adversarial-resilient features (Unicode normalization, 
   Levenshtein distance, query parameter analysis)
3. **Regular Retraining**: Retrain on a rolling window of data including live phishing feeds
4. **Adversarial Training**: Include adversarial examples in the training set
5. **Human-in-the-Loop**: Flag low-confidence predictions for manual review
6. **Monitoring**: Track per-attack accuracy over time to detect emerging threats

"""


# ═════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 70)
    print("  ADVERSARIAL TEST SUITE")
    print("  Testing phishing URL detection models against real-world attacks")
    print("=" * 70)
    
    # ── Generate attack cases ────────────────────────────────────────────────
    print("\n[1/6] Generating character substitution attacks...")
    char_sub_cases = generate_character_substitution()
    print(f"       {len(char_sub_cases)} test cases")
    
    print("[2/6] Generating homoglyph attacks...")
    homoglyph_cases = generate_homoglyph_attacks()
    print(f"       {len(homoglyph_cases)} test cases")
    
    print("[3/6] Generating URL shortener attacks...")
    shortener_cases = generate_url_shorteners()
    print(f"       {len(shortener_cases)} test cases")
    
    print("[4/6] Generating benign path + malicious query attacks...")
    benign_path_cases = generate_benign_path_malicious_query()
    print(f"       {len(benign_path_cases)} test cases")
    
    print("[5/6] Fetching real phishing URLs from OpenPhish...")
    real_phishing_urls = fetch_openphish_feed(max_urls=50)
    if real_phishing_urls:
        real_phishing_cases = [(url, "phishing") for url in real_phishing_urls]
    else:
        print("[adversarial] Using fallback synthetic phishing URLs")
        real_phishing_cases = [
            ("http://secure-login-paypal.com/account/verify", "phishing"),
            ("http://apple-id-icloud-support.net/login", "phishing"),
            ("http://netflix-account-update.xyz/secure", "phishing"),
            ("http://bankofamerica-secure-login.com/signin", "phishing"),
            ("http://microsoft-office365-renewal.com/verify", "phishing"),
            ("http://0.0.0.0.example.com/login", "phishing"),
            ("http://example.com@evil.com/login", "phishing"),
            ("http://dropbox-login-verify.com/secure", "phishing"),
            ("http://amazon-order-confirm-12345.com/verify", "phishing"),
            ("http://google-drive-share-xyz.com/file", "phishing"),
        ]
    print(f"       {len(real_phishing_cases)} test cases")
    
    print("[6/6] Generating benign baseline URLs...")
    benign_cases = generate_benign_baseline()
    print(f"       {len(benign_cases)} test cases")
    
    # ── Organize attack sets ─────────────────────────────────────────────────
    attack_sets = {
        "character_substitution": char_sub_cases,
        "homoglyph": homoglyph_cases,
        "url_shorteners": shortener_cases,
        "benign_path_malicious_query": benign_path_cases,
        "real_phishing": real_phishing_cases,
    }
    
    # ── Run tests ────────────────────────────────────────────────────────────
    all_results = {}
    
    for model_name, model in models.items():
        print(f"\n{'─' * 70}")
        print(f"  Testing: {model_name}")
        print(f"{'─' * 70}")
        
        model_results = {}
        
        # Test each attack class
        for attack_name, cases in attack_sets.items():
            print(f"  → {attack_name.replace('_', ' ').title()} ({len(cases)} URLs)...", end=" ")
            result = evaluate_attack_set(model, model_name, cases, attack_name)
            if result["total"] > 0:
                if attack_name == "real_phishing":
                    print(f"Accuracy: {result['accuracy']:.1%}")
                else:
                    print(f"Accuracy: {result['accuracy']:.1%}")
            else:
                print("Skipped (no valid URLs)")
            model_results[attack_name] = result
        
        # Test benign baseline
        print(f"  → Benign Baseline ({len(benign_cases)} URLs)...", end=" ")
        benign_result = evaluate_benign_set(model, model_name, benign_cases)
        print(f"FP Rate: {benign_result['false_positive_rate']:.1%}")
        model_results["benign_baseline"] = benign_result
        
        all_results[model_name] = model_results
    
    # ── Generate report ──────────────────────────────────────────────────────
    print(f"\n{'=' * 70}")
    print("  Generating report...")
    report = generate_report(all_results)
    
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = RESULTS_DIR / "adversarial_report.md"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"  Report saved to: {report_path}")
    
    # Save detailed results as JSON
    results_path = RESULTS_DIR / "adversarial_test_results.json"
    serializable = {}
    for model_name, model_results in all_results.items():
        serializable[model_name] = {}
        for attack_name, result in model_results.items():
            r = dict(result)
            # Convert numpy types to native Python types
            for key, val in r.items():
                if isinstance(val, (np.integer,)):
                    r[key] = int(val)
                elif isinstance(val, (np.floating,)):
                    r[key] = float(val)
            serializable[model_name][attack_name] = r
    
    with open(results_path, "w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2, default=str)
    print(f"  Detailed results saved to: {results_path}")
    
    # ── Print summary ────────────────────────────────────────────────────────
    print(f"\n{'=' * 70}")
    print("  SUMMARY")
    print(f"{'=' * 70}")
    
    for model_name in sorted(all_results.keys()):
        results = all_results[model_name]
        accs = []
        for attack, r in results.items():
            if attack == "benign_baseline":
                accs.append(r["specificity"])
            else:
                accs.append(r["accuracy"])
        
        print(f"  {model_name}: avg accuracy = {np.mean(accs):.1%}")
        for attack, r in results.items():
            if attack == "benign_baseline":
                print(f"    {attack.replace('_', ' ').title()}: FP Rate = {r['false_positive_rate']:.1%}")
            else:
                print(f"    {attack.replace('_', ' ').title()}: {r['accuracy']:.1%}")
    
    print(f"\n  Report: {report_path}")
    print("=" * 70)


if __name__ == "__main__":
    main()
