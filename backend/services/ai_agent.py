"""
AI Security Agent Service
----------------------------
Uses self-hosted Ollama (Llama 3.1 8B) for generating explanations
based on actual SHAP values.

Why Ollama over paid APIs:
- Self-hosted, no API key dependencies
- Runs locally, no external service calls
- Open-source models (Llama 3.1, Qwen2.5, etc.)
- No cost, no rate limits, full control

Install Ollama: https://ollama.com/download
Pull model: ollama pull llama3.1

Set in your .env:
    OLLAMA_BASE_URL=http://localhost:11434 (default)
    OLLAMA_MODEL=llama3.1 (default)
"""

from __future__ import annotations

import os

import requests

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:1b")

# Import RAG service for threat intelligence integration
try:
    from services.rag_service import get_rag_instance
    RAG_AVAILABLE = True
except ImportError:
    RAG_AVAILABLE = False
    print("[ai_agent] RAG service not available. Install with: pip install chromadb sentence-transformers")


def _fallback_explanation(url: str, prediction: str, top_shap_features: list[dict]) -> str:
    """No-LLM fallback: builds a readable explanation directly from SHAP values."""
    if not top_shap_features:
        return f"The model classified '{url}' as {prediction}, but no SHAP breakdown was available."

    lines = [f"The model classified '{url}' as {prediction}. The main contributing factors were:"]
    for feat in top_shap_features[:5]:
        direction = "increased" if feat["shap_value"] > 0 else "decreased"
        lines.append(
            f"- {feat['feature']} = {feat['value']} ({direction} phishing likelihood, "
            f"SHAP impact: {feat['shap_value']:.4f})"
        )
    return "\n".join(lines)


def verify_url_content(url: str, page_content: str) -> tuple[bool, str]:
    """
    Use LLM to verify if the URL content is legitimate or phishing.
    Returns (is_legitimate, explanation).
    
    This helps reduce false positives by having the AI analyze the actual
    page content before making a final decision.
    """
    prompt = f"""You are a neutral security expert analyzing a webpage.

URL: {url}

Page content (first 2000 characters):
{page_content[:2000]}

Analyze this content objectively. Look for BOTH legitimate and suspicious indicators:

Legitimate indicators:
- Professional design and branding
- Clear company information and contact details
- Proper SSL certificate and secure connection
- No suspicious forms asking for sensitive data
- Professional language and grammar

Suspicious indicators:
- Brand impersonation (claiming to be Microsoft, Google, etc. without being the real site)
- Suspicious forms asking for passwords, credit cards, or personal info
- Poor grammar, spelling errors, or unprofessional design
- Urgency tactics ("your account will be deleted", "act now", etc.)
- Mismatched branding or logos

Respond with exactly one of these two lines:
LEGITIMATE: [brief explanation why it's legitimate]
PHISHING: [brief explanation why it's phishing]

Be FAIR and NEUTRAL. Only mark as PHISHING if there are CLEAR, STRONG indicators of phishing.
If content appears legitimate or you're uncertain, mark as LEGITIMATE.
"""

    try:
        response = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.2,
                    "num_predict": 200,
                }
            },
            timeout=30
        )
        
        if response.status_code == 200:
            result = response.json().get("response", "").strip()
            
            # Parse the response
            if result.startswith("LEGITIMATE:"):
                explanation = result.replace("LEGITIMATE:", "").strip()
                return True, explanation
            elif result.startswith("PHISHING:"):
                explanation = result.replace("PHISHING:", "").strip()
                return False, explanation
            else:
                # Fallback: try to detect from content
                is_legit = "legitimate" in result.lower() and "phishing" not in result.lower()
                return is_legit, result
        else:
            print(f"[ai_agent] Ollama API error: {response.status_code}")
            return True, "Unable to verify (API error)"
            
    except Exception as e:
        print(f"[ai_agent] Ollama connection error: {e}")
        return True, "Unable to verify (connection error)"


def retrieve_threat_intelligence(url: str, top_shap_features: list[dict]) -> tuple[str, str]:
    """Retrieve RAG threat intelligence context and citations concurrently."""
    rag_context = ""
    rag_citations = ""
    if not RAG_AVAILABLE:
        return rag_context, rag_citations

    try:
        rag = get_rag_instance()
        top_feats = [f["feature"] for f in top_shap_features[:3]] if top_shap_features else []
        query = f"URL: {url}. Features: {', '.join(top_feats)}"
        contexts = rag.retrieve_relevant_context(query, n_results=2)
        
        if contexts:
            rag_context = "\n\nRelevant Threat Intelligence:\n"
            for ctx in contexts:
                source = ctx["metadata"].get("source", "unknown")
                text = ctx["text"][:200]
                rag_context += f"- {source}: {text}...\n"
            
            rag_citations = "\n\nThreat Intelligence Citations:\n"
            for ctx in contexts:
                source = ctx["metadata"].get("source", "unknown")
                if source == "openphish":
                    rag_citations += f"- OpenPhish: {ctx['metadata'].get('url', 'N/A')}\n"
                elif source == "mitre_attack":
                    rag_citations += f"- MITRE ATT&CK: {ctx['metadata'].get('name', 'N/A')} ({ctx['metadata'].get('technique_id', 'N/A')})\n"
                elif source == "incident_writeup":
                    rag_citations += f"- Incident: {ctx['metadata'].get('title', 'N/A')}\n"
    except Exception as e:
        print(f"[ai_agent] RAG retrieval failed: {e}")

    return rag_context, rag_citations


def explain_prediction(
    url: str,
    prediction: str,
    confidence: float,
    risk_level: str,
    risk_override_reason: str | None,
    top_shap_features: list[dict],
    rag_context: str | None = None,
    rag_citations: str | None = None,
) -> str:
    """
    top_shap_features: list of dicts like
        [{"feature": "domain_age_days", "value": 3, "shap_value": 0.42}, ...]
    sorted by absolute SHAP impact, most important first.

    Returns a natural-language explanation GROUNDED in the actual SHAP values —
    not a generic narration of the raw feature JSON.
    
    Includes RAG threat intelligence citations when available.
    """
    # Generate verdict line based on risk_level
    verdict_map = {
        "safe": "✅ SAFE — no significant risk signals detected.",
        "low_risk": "⚠️ LOW RISK — proceed with caution.",
        "suspicious": "⚠️ SUSPICIOUS — not safe to trust without further checking.",
        "high_risk": "🚫 NOT SAFE — this URL shows strong phishing indicators.",
    }
    verdict = verdict_map.get(risk_level, "⚠️ UNKNOWN — unable to determine risk level.")

    # If there's an override reason, modify the verdict
    if risk_override_reason:
        if risk_level == "high_risk":
            verdict = f"🚫 NOT SAFE — {risk_override_reason}"
        elif risk_level == "suspicious":
            verdict = f"⚠️ SUSPICIOUS — {risk_override_reason}"

    # Build SHAP summary — used for the Ollama prompt and as context
    shap_summary = "\n".join(
        f"- {f['feature']} = {f['value']} (SHAP contribution: {f['shap_value']:+.4f}, "
        f"{'pushes toward phishing' if f['shap_value'] > 0 else 'pushes toward legitimate'})"
        for f in top_shap_features[:8]
    )

    # If RAG context wasn't passed concurrently from prediction_service, retrieve it now
    if rag_context is None or rag_citations is None:
        fetched_ctx, fetched_cit = retrieve_threat_intelligence(url, top_shap_features)
        rag_context = fetched_ctx if rag_context is None else rag_context
        rag_citations = fetched_cit if rag_citations is None else rag_citations

    prompt = f"""You are a security analyst explaining a phishing-detection model's decision.

URL analyzed: {url}
Model prediction: {prediction}
Model confidence: {confidence:.1%}
Risk level: {risk_level}
{f'Override reason: {risk_override_reason}' if risk_override_reason else ''}

The model's SHAP explanation (these are the actual feature attributions that drove the model's decision):
{shap_summary}
{rag_context}

IMPORTANT: You are explaining the MODEL'S reasoning process, not just describing the URL. The SHAP values above show exactly which features pushed the model toward its prediction and by how much.
{f'Use the threat intelligence context above to cite known phishing patterns or techniques that match this URL.' if rag_context else ''}

Start your response with this exact verdict line: "{verdict}"

Then write a 3-4 sentence explanation that:
1. Identifies the KEY features that most strongly influenced the model's decision (highest absolute SHAP values)
2. Explains HOW those features pushed the model toward its prediction (positive SHAP = pushed toward phishing, negative = pushed toward legitimate)
3. Synthesizes the pattern - what the combination of these SHAP-driven factors means from a security perspective
{f'4. References relevant threat intelligence patterns from the context above if applicable' if rag_context else ''}

Do NOT simply list features or describe the URL in generic terms. Focus on the MODEL'S actual decision-making process as revealed by SHAP values.
{f'Note: The risk level was overridden due to: {risk_override_reason}' if risk_override_reason else ''}
"""

    try:
        response = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "keep_alive": "30m",
                "options": {
                    "temperature": 0.3,
                    "num_predict": 300,
                }
            },
            timeout=5  # Reduced from 30 to 5 seconds to fail fast
        )
        
        if response.status_code == 200:
            result = response.json()
            explanation = result.get("response", "").strip()
            # Append RAG citations if available
            if rag_citations:
                explanation += rag_citations
            return explanation
        else:
            print(f"[ai_agent] Ollama API error: {response.status_code}")
            fallback = _fallback_explanation(url, prediction, top_shap_features)
            return f"{verdict}\n\n{fallback}\n\n(Note: AI-generated narrative unavailable — Ollama API error){rag_citations}"
            
    except Exception as e:
        # Never let an LLM outage break the /predict endpoint
        print(f"[ai_agent] Ollama connection error: {e}")
        fallback = _fallback_explanation(url, prediction, top_shap_features)
        return f"{verdict}\n\n{fallback}\n\n(Note: AI-generated narrative unavailable — {e}){rag_citations}"
