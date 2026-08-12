"""
Agent Tools for LangGraph
--------------------------
Tools that the AI agent can use to gather information and make decisions.
"""

from typing import Dict, Any
from services.domain_intel import get_domain_intelligence
from services.virus_check import check_url_reputation
from services.feature_extractor import build_feature_vector
from services.model_registry import model, FEATURE_ORDER
from services.threat_intel_rag import get_threat_intel_rag
import numpy as np
import json


def whois_lookup_tool(url: str) -> Dict[str, Any]:
    """Tool: Perform WHOIS lookup on a domain."""
    try:
        domain_info = get_domain_intelligence(url)
        return {
            "tool": "whois_lookup",
            "url": url,
            "result": {
                "domain": domain_info["domain"],
                "domain_exists": domain_info["domain_exists"],
                "domain_age_days": domain_info["domain_age_days"],
                "creation_date": domain_info["creation_date"],
                "registrar": domain_info["registrar"],
                "has_mx_record": domain_info["has_mx_record"],
                "has_ns_record": domain_info["has_ns_record"],
                "dns_resolves": domain_info["dns_resolves"],
            }
        }
    except Exception as e:
        return {
            "tool": "whois_lookup",
            "url": url,
            "error": str(e)
        }


def virustotal_check_tool(url: str) -> Dict[str, Any]:
    """Tool: Check URL reputation with VirusTotal."""
    try:
        vt_result = check_url_reputation(url)
        return {
            "tool": "virustotal_check",
            "url": url,
            "result": vt_result
        }
    except Exception as e:
        return {
            "tool": "virustotal_check",
            "url": url,
            "error": str(e)
        }


def feature_analysis_tool(url: str) -> Dict[str, Any]:
    """Tool: Analyze URL features."""
    try:
        feature_vector, raw_features = build_feature_vector(url, FEATURE_ORDER)
        X = np.array([feature_vector])
        
        prediction = model.predict(X)[0]
        proba = model.predict_proba(X)[0]
        confidence = float(np.max(proba))
        
        return {
            "tool": "feature_analysis",
            "url": url,
            "result": {
                "prediction": int(prediction),
                "confidence": confidence,
                "raw_features": raw_features
            }
        }
    except Exception as e:
        return {
            "tool": "feature_analysis",
            "url": url,
            "error": str(e)
        }


def escalate_risk_tool(url: str, reason: str) -> Dict[str, Any]:
    """Tool: Escalate a URL for manual review."""
    return {
        "tool": "escalate_risk",
        "url": url,
        "reason": reason,
        "action": "ESCALATED_FOR_MANUAL_REVIEW的通知"
    }


def block_url_tool(url: str, reason: str) -> Dict[str, Any]:
    """Tool: Block a URL."""
    return {
        "tool": "block_url",
        "url": url,
        "reason": reason,
        "action": "BLOCKED"
    }


def allow_url_tool(url: str, reason: str) -> Dict[str, Any]:
    """Tool: Allow a URL."""
    return {
        "tool": "allow_url",
        "url": url,
        "reason": reason,
        "action": "ALLOWED"
    }


def search_threat_intel_tool(query: str, source_filter: str = None) -> Dict[str, Any]:
    """Tool: Search threat intelligence database for relevant context."""
    try:
        rag = get_threat_intel_rag()
        results = rag.query_threat_intel(query, n_results=5, source_filter=source_filter)
        
        return {
            "tool": "search_threat_intel",
            "query": query,
            "source_filter": source_filter,
            "result": {
                "count": len(results),
                "results": results
            }
        }
    except Exception as e:
        return {
            "tool": "search_threat_intel",
            "query": query,
            "error": str(e)
        }


def search_similar_phishing_tool(url: str) -> Dict[str, Any]:
    """Tool: Search for similar phishing URLs in threat intelligence."""
    try:
        rag = get_threat_intel_rag()
        results = rag.query_threat_intel(url, n_results=5, source_filter="openphish")
        
        return {
            "tool": "search_similar_phishing",
            "url": url,
            "result": {
                "count": len(results),
                "similar_urls": [r['metadata'].get('url', '') for r in results if 'url' in r['metadata']],
                "results": results
            }
        }
    except Exception as e:
        return {
            "tool": "search_similar_phishing",
            "url": url,
            "error": str(e)
        }


def get_attack_techniques_tool(attack_type: str = None) -> Dict[str, Any]:
    """Tool: Get MITRE ATT&CK techniques relevant to the analysis."""
    try:
        rag = get_threat_intel_rag()
        
        if attack_type:
            query = f"phishing {attack_type}"
        else:
            query = "phishing attack techniques"
        
        results = rag.query_threat_intel(query, n_results=5, source_filter="mitre_attack")
        
        return {
            "tool": "get_attack_techniques",
            "attack_type": attack_type,
            "result": {
                "count": len(results),
                "techniques": results
            }
        }
    except Exception as e:
        return {
            "tool": "get_attack_techniques",
            "attack_type": attack_type,
            "error": str(e)
        }


def search_incident_writeups_tool(query: str) -> Dict[str, Any]:
    """Tool: Search incident writeups for similar attack patterns."""
    try:
        rag = get_threat_intel_rag()
        results = rag.query_threat_intel(query, n_results=3, source_filter="incident_writeup")
        
        return {
            "tool": "search_incident_writeups",
            "query": query,
            "result": {
                "count": len(results),
                "incidents": results
            }
        }
    except Exception as e:
        return {
            "tool": "search_incident_writeups",
            "query": query,
            "error": str(e)
        }


# Tool registry
AVAILABLE_TOOLS = {
    "whois_lookup": whois_lookup_tool,
    "virustotal_check": virustotal_check_tool,
    "feature_analysis": feature_analysis_tool,
    "escalate_risk": escalate_risk_tool,
    "block_url": block_url_tool,
    "allow_url": allow_url_tool,
    "search_threat_intel": search_threat_intel_tool,
    "search_similar_phishing": search_similar_phishing_tool,
    "get_attack_techniques": get_attack_techniques_tool,
    "search_incident_writeups": search_incident_writeups_tool,
}
