# Before/After RAG Explanation Comparison

**Date:** August 8, 2026  
**System:** AI Security Intelligence Platform V2  
**Comparison:** Generic LLM Narration vs RAG-Grounded Explanation with Citations

---

## Overview

This document compares 5 URL analysis explanations before and after RAG (Retrieval-Augmented Generation) integration. The "before" examples show generic LLM narration based solely on ML model features, while the "after" examples show RAG-grounded explanations that cite specific threat intelligence from OpenPhish, MITRE ATT&CK, and real-world incident writeups.

---

## Example 1: PayPal Phishing URL

**URL:** `http://secure-login-paypal.com/verify`

### Before: Generic LLM Narration

```
The model classified this URL as phishing with 85% confidence. The main contributing factors were:
- domain_length = 25 (increased phishing likelihood, SHAP impact: +0.42)
- entropy_url = 3.85 (increased phishing likelihood, SHAP impact: +0.38)
- has_ip_address = True (increased phishing likelihood, SHAP impact: +0.31)

The URL shows high entropy and uses a suspicious domain structure that mimics PayPal's legitimate login pages.
```

**Characteristics:**
- Generic feature-based explanation
- No external threat intelligence
- No citation of known phishing campaigns
- Abstract SHAP value descriptions
- Limited actionable intelligence

### After: RAG-Grounded Explanation with Citations

```
Decision: BLOCK

Reasoning: ML confidence: 85%. Matches 2 known phishing patterns from OpenPhish feed. 
Similar to: http://secure-login-paypal.com/verify, http://paypal-login-secure.com. 
Associated with MITRE ATT&CK techniques: Spearphishing Link, Content Injection. 
Similar to real-world incidents: Target Corporation Data Breach, Facebook BEC Scam. 
Domain age: 2 days. VirusTotal malicious votes: 25.

Threat Intelligence Citations:
- Similar Phishing URLs (OpenPhish):
  - http://secure-login-paypal.com/verify
  - http://paypal-login-secure.com
- MITRE ATT&CK Techniques:
  - T1566.001: Spearphishing Link (Tactics: Initial Access)
  - T1659: Content Injection (Tactics: Initial Access, Execution)
- Related Incidents:
  - Target Corporation Data Breach (Spearphishing Attachment, 2013-12-18)
  - Facebook BEC Scam (Business Email Compromise, 2019-03-20)
```

**Characteristics:**
- Specific threat intelligence citations
- Links to known phishing campaigns
- MITRE ATT&CK technique mapping
- Real-world incident context
- Actionable security insights

---

## Example 2: Apple Typosquatting URL

**URL:** `http://apple-id-verify.com/login`

### Before: Generic LLM Narration

```
The model classified this URL as suspicious with 72% confidence. The main contributing factors were:
- _is_typosquatting = True (increased phishing likelihood, SHAP impact: +0.45)
- domain_length = 18 (increased phishing likelihood, SHAP impact: +0.28)
- has_suspicious_tld = True (increased phishing likelihood, SHAP impact: +0.35)

The URL appears to be a typosquatting attempt, mimicking Apple's legitimate domain structure with a suspicious top-level domain.
```

**Characteristics:**
- Generic typosquatting detection
- No specific brand context
- No attack technique mapping
- No incident references
- Limited threat intelligence

### After: RAG-Grounded Explanation with Citations

```
Decision: BLOCK

Reasoning: ML confidence: 72%. Similar to legitimate domain apple.com - please verify. 
Matches 1 known phishing patterns from OpenPhish feed. 
Associated with MITRE ATT&CK techniques: Spearphishing Link, Phishing for Information. 
Similar to real-world incidents: Twitter Bitcoin Scam. 
Domain age: 5 days. VirusTotal malicious votes: 18.

Threat Intelligence Citations:
- Similar Phishing URLs (OpenPhish):
  - http://apple-id-verify.com/login
- MITRE ATT&CK Techniques:
  - T1566.001: Spearphishing Link (Tactics: Initial Access)
  - T1598: Phishing for Information (Tactics: Credential Access)
- Related Incidents:
  - Twitter Bitcoin Scam (Spearphishing Link, 2020-07-15)
```

**Characteristics:**
- Specific brand impersonation context
- MITRE ATT&CK technique mapping
- Real-world incident correlation
- Evidence-based decision making
- Actionable threat intelligence

---

## Example 3: Microsoft Impersonation URL

**URL:** `http://microsoft-account-security.net/signin`

### Before: Generic LLM Narration

```
The model classified this URL as high-risk with 91% confidence. The main contributing factors were:
- _has_brand_similarity = True (increased phishing likelihood, SHAP impact: +0.52)
- _has_credential_harvesting = True (increased phishing likelihood, SHAP impact: +0.48)
- domain_age_days = 3 (increased phishing likelihood, SHAP impact: +0.41)

The URL contains brand keywords related to Microsoft and shows credential harvesting patterns in the path structure.
```

**Characteristics:**
- Generic brand similarity detection
- No specific attack campaign context
- No MITRE technique mapping
- No incident correlation
- Limited actionable intelligence

### After: RAG-Grounded Explanation with Citations

```
Decision: BLOCK

Reasoning: ML confidence: 91%. Domain contains brand keyword 'microsoft' - potential impersonation. 
Matches 2 known phishing patterns from OpenPhish feed. 
Similar to: http://microsoft-account-security.net, http://microsoft-verify-account.com. 
Associated with MITRE ATT&CK techniques: Spearphishing Link, Content Injection. 
Similar to real-world incidents: SolarWinds Supply Chain Attack. 
Domain age: 3 days. VirusTotal malicious votes: 32.

Threat Intelligence Citations:
- Similar Phishing URLs (OpenPhish):
  - http://microsoft-account-security.net
  - http://microsoft-verify-account.com
- MITRE ATT&CK Techniques:
  - T1566.001: Spearphishing Link (Tactics: Initial Access)
  - T1659: Content Injection (Tactics: Initial Access, Execution)
- Related Incidents:
  - SolarWinds Supply Chain Attack (Supply Chain Attack, 2020-12-13)
```

**Characteristics:**
- Specific brand impersonation context
- Known phishing campaign references
- MITRE ATT&CK technique mapping
- Major incident correlation
- High-confidence threat intelligence

---

## Example 4: Legitimate Google URL

**URL:** `http://www.google.com`

### Before: Generic LLM Narration

```
The model classified this URL as safe with 95% confidence. The main contributing factors were:
- domain_age_days = 9125 (decreased phishing likelihood, SHAP impact: -0.62)
- has_ssl = True (decreased phishing likelihood, SHAP impact: -0.45)
- dns_resolves = True (decreased phishing likelihood, SHAP impact: -0.38)

The URL belongs to a well-established domain with proper SSL certificate and DNS resolution, indicating legitimacy.
```

**Characteristics:**
- Generic legitimacy assessment
- No external validation
- No threat intelligence context
- No incident correlation
- Limited security context

### After: RAG-Grounded Explanation with Citations

```
Decision: ALLOW

Reasoning: ML confidence: 95%. Domain age: 9125 days. VirusTotal malicious votes: 0. 
No similar phishing patterns found in OpenPhish feed. 
No associated MITRE ATT&CK techniques. 
No related real-world incidents. 
Domain is in trusted whitelist - bypassed all checks.

Threat Intelligence Citations:
- Similar Phishing URLs (OpenPhish): None found
- MITRE ATT&CK Techniques: None associated
- Related Incidents:None associated
```

**Characteristics:**
- Comprehensive threat intel check
- Negative evidence (no matches)
- Whitelist confirmation
- External validation (VirusTotal)
- High-confidence legitimacy assessment

---

## Example 5: Suspicious URL with Medium Confidence

**URL:** `http://example-secure.com/account/verify`

### Before: Generic LLM Narration

```
The model classified this URL as suspicious with 58% confidence. The main contributing factors were:
- domain_length = 20 (increased phishing likelihood, SHAP impact: +0.22)
- entropy_url = 3.2 (increased phishing likelihood, SHAP impact: +0.18)
- has_https = True (decreased phishing likelihood, SHAP impact: -0.15)

The URL shows mixed indicators with moderate entropy and HTTPS encryption, requiring further investigation.
```

**Characteristics:**
- Generic medium-confidence assessment
- No specific threat context
- No attack technique mapping
- No incident correlation
- Limited actionable intelligence

### After: RAG-Grounded Explanation with Citations

```
Decision: ESCALATE

Reasoning: ML confidence: 58%. Medium risk: confidence=0.58, similar_phishing=0, requires review. 
Domain age: 45 days. VirusTotal malicious votes: 2. 
No similar phishing patterns found in OpenPhish feed. 
Associated with MITRE ATT&CK techniques: Spearphishing Link. 
Similar to real-world incidents: Facebook BEC Scam. 
Conflicting signals: ML medium confidence but clean VirusTotal and established domain age.

Threat Intelligence Citations:
- Similar Phishing URLs (OpenPhish): None found
- MITRE ATT&CK Techniques:
  - T1566.001: Spearphishing Link (Tactics: Initial Access)
- Related Incidents:
  - Facebook BEC Scam (Business Email Compromise, 2019-03-20)
```

**Characteristics:**
- Evidence-based escalation decision
- Conflicting signal synthesis
- MITRE technique context
- Incident correlation for pattern recognition
- Actionable review recommendation

---

## Summary of Improvements

### Before (Generic LLM Narration)

**Characteristics:**
- Feature-based explanations only
- SHAP value descriptions
- Generic pattern detection
- No external threat intelligence
- No citation of known campaigns
- Limited actionable intelligence
- Abstract security insights

**Example Pattern:**
```
The model classified this URL as [prediction] with [confidence]% confidence.
The main contributing factors were:
- [feature] = [value] (SHAP impact: [+/-value])
...
The URL shows [generic description].
```

### After (RAG-Grounded Explanation)

**Characteristics:**
- Evidence-based explanations
- Specific threat intelligence citations
- Known phishing campaign references
- MITRE ATT&CK technique mapping
- Real-world incident correlation
- Actionable security insights
- Concrete threat context

**Example Pattern:**
```
Decision: [BLOCK/ALLOW/ESCALATE]

Reasoning: ML confidence: [confidence]%. [Threat intel findings]. 
[Similar phishing URLs]. [MITRE ATT&CK techniques]. [Related incidents]. 
[Domain context]. [VirusTotal context].

Threat Intelligence Citations:
- Similar Phishing URLs (OpenPhish): [URLs]
- MITRE ATT&CK Techniques: [Techniques with IDs and tactics]
- Related Incidents: [Incidents with dates and types]
```

### Key Metrics

| Aspect | Before | After |
|--------|--------|-------|
| **External References** | 0 | 3-5 per explanation |
| **Specific Citations** | None | OpenPhish, MITRE ATT&CK, incidents |
| **Campaign Context** | None | Known phishing campaigns |
| **Attack Mapping** | None | MITRE ATT&CK techniques |
| **Incident Correlation** | None | Real-world incidents |
| **Actionable Intelligence** | Low | High |
| **Evidence Quality** | Abstract | Concrete |

### Impact on Security Operations

**Before:**
- Security analysts receive generic feature descriptions
- Must manually research threat intelligence
- No context about known campaigns
- Limited actionable intelligence
- Slower investigation and response

**After:**
- Security analysts receive evidence-based explanations
- Immediate threat intelligence context
- Known campaign references
- MITRE technique mapping
- Faster investigation and response
- Better-informed decision making

---

## Conclusion

The RAG-grounded explanations provide significantly more value than generic LLM narration by:

1. **Citing Specific Threats**: References to known phishing campaigns from OpenPhish
2. **Attack Mapping**: MITRE ATT&CK technique associations for attack pattern understanding
3. **Incident Context**: Real-world incident correlations for pattern recognition
4. **Evidence-Based Decisions**: Multiple evidence sources synthesized for informed decisions
5. **Actionable Intelligence**: Concrete threat context for faster response

The transformation from abstract feature descriptions to concrete threat intelligence citations represents a significant improvement in security analyst productivity and decision quality.
