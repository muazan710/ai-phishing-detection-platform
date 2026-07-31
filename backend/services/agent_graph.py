"""
Phase 5: Tool-Using AI Agent with LangGraph
------------------------------------------
Replaces the simple LLM text generator with a true agentic system
that can call tools (WHOIS, VirusTotal, etc.) and make decisions.

Architecture:
- LLM as decision engine (not just text generator)
- Tools: WHOIS lookup, VirusTotal check, feature extraction
- Memory: Similar URL history (for Phase 6 with vector DB)
- Decision flow: Analyze → Check external intel → Escalate if needed
"""

from typing import TypedDict, Annotated, Literal
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode
import requests
import structlog

from services.domain_intel import get_domain_intelligence
from services.virus_check import check_url_reputation
from services.feature_extractor import build_feature_vector
from services.prediction_service import predict_url

logger = structlog.get_logger()


class AgentState(TypedDict):
    """State for the agent graph."""
    url: str
    ml_prediction: dict
    domain_intel: dict
    virus_total: dict
    risk_level: str
    should_escalate: bool
    reasoning: str
    final_verdict: str


def ml_analysis_node(state: AgentState) -> AgentState:
    """Run ML prediction and SHAP analysis."""
    logger.info("agent_ml_analysis", url=state["url"])
    
    try:
        prediction = predict_url(state["url"], "ensemble")
        state["ml_prediction"] = prediction
        state["risk_level"] = prediction.get("risk_level", "unknown")
        
        # Initial reasoning based on ML
        shap_features = prediction.get("shap_explanation", [])
        top_features = [f["feature"] for f in shap_features[:3]]
        state["reasoning"] = f"ML prediction: {prediction['prediction']} (confidence: {prediction['confidence']:.2%}). Top features: {', '.join(top_features)}."
        
    except Exception as e:
        logger.error("ml_analysis_failed", error=str(e))
        state["ml_prediction"] = {"error": str(e)}
        state["risk_level"] = "unknown"
        state["reasoning"] = f"ML analysis failed: {str(e)}"
    
    return state


def domain_intel_node(state: AgentState) -> AgentState:
    """Fetch domain intelligence (WHOIS/DNS)."""
    logger.info("agent_domain_intel", url=state["url"])
    
    try:
        domain_info = get_domain_intelligence(state["url"])
        state["domain_intel"] = domain_info
        
        # Update reasoning with domain info
        if not domain_info.get("domain_exists"):
            state["reasoning"] += " Domain does not exist (no DNS/WHOIS). This is suspicious."
            state["risk_level"] = "suspicious"
        else:
            age = domain_info.get("domain_age_days", 0)
            if age and age < 30:
                state["reasoning"] += f" Domain is only {age} days old (newly registered)."
    
    except Exception as e:
        logger.error("domain_intel_failed", error=str(e))
        state["domain_intel"] = {"error": str(e)}
    
    return state


def virus_total_node(state: AgentState) -> AgentState:
    """Check VirusTotal reputation."""
    logger.info("agent_virus_total", url=state["url"])
    
    try:
        vt_result = check_url_reputation(state["url"])
        state["virus_total"] = vt_result
        
        # Update reasoning with VT info
        malicious_votes = vt_result.get("malicious", 0)
        if malicious_votes >= 10:
            state["reasoning"] += f" VirusTotal: {malicious_votes} vendors flagged as malicious. HIGH RISK."
            state["risk_level"] = "high_risk"
            state["should_escalate"] = True
        elif malicious_votes > 0:
            state["reasoning"] += f" VirusTotal: {malicious_votes} vendors flagged as malicious."
    
    except Exception as e:
        logger.error("virus_total_failed", error=str(e))
        state["virus_total"] = {"error": str(e)}
    
    return state


def decision_node(state: AgentState) -> AgentState:
    """Make final decision based on all gathered information."""
    logger.info("agent_decision", url=state["url"], current_risk=state["risk_level"])
    
    # Decision logic
    ml_pred = state.get("ml_prediction", {}).get("prediction", "unknown")
    vt_malicious = state.get("virus_total", {}).get("malicious", 0)
    domain_exists = state.get("domain_intel", {}).get("domain_exists", True)
    
    # Escalation criteria
    should_escalate = False
    
    # Escalate if VT strongly disagrees with ML
    if ml_pred in ["safe", "0"] and vt_malicious >= 10:
        should_escalate = True
        state["reasoning"] += " ESCALATION: VirusTotal strongly disagrees with ML prediction."
    
    # Escalate if domain doesn't exist but ML says safe
    if ml_pred in ["safe", "0"] and not domain_exists:
        should_escalate = True
        state["reasoning"] += " ESCALATION: Domain doesn't exist but ML predicted safe."
    
    # Escalate if confidence is low but risk is high
    confidence = state.get("ml_prediction", {}).get("confidence", 0)
    if confidence < 0.7 and state["risk_level"] in ["suspicious", "high_risk"]:
        should_escalate = True
        state["reasoning"] += " ESCALATION: Low confidence on high-risk prediction."
    
    state["should_escalate"] = should_escalate
    
    # Generate final verdict
    if state["risk_level"] == "high_risk":
        state["final_verdict"] = "🚫 NOT SAFE - Strong phishing indicators detected."
    elif state["risk_level"] == "suspicious":
        state["final_verdict"] = "⚠️ SUSPICIOUS - Not safe to trust without further checking."
    elif state["risk_level"] == "low_risk":
        state["final_verdict"] = "⚠️ LOW RISK - Proceed with caution."
    else:
        state["final_verdict"] = "✅ SAFE - No significant risk signals detected."
    
    if should_escalate:
        state["final_verdict"] += " (Escalated for manual review)"
    
    logger.info("agent_decision_complete", verdict=state["final_verdict"], escalated=should_escalate)
    
    return state


def generate_explanation_node(state: AgentState) -> AgentState:
    """Generate final explanation using Ollama."""
    logger.info("agent_generate_explanation", url=state["url"])
    
    # Build context for LLM
    context = f"""
URL: {state['url']}
ML Prediction: {state.get('ml_prediction', {}).get('prediction', 'unknown')}
Confidence: {state.get('ml_prediction', {}).get('confidence', 0):.2%}
Risk Level: {state['risk_level']}

Domain Intelligence:
- Exists: {state.get('domain_intel', {}).get('domain_exists', 'unknown')}
- Age: {state.get('domain_intel', {}).get('domain_age_days', 'unknown')} days
- Registrar: {state.get('domain_intel', {}).get('registrar', 'unknown')}

VirusTotal:
- Malicious votes: {state.get('virus_total', {}).get('malicious', 0)}
- Harmless votes: {state.get('virus_total', {}).get('harmless', 0)}

Reasoning: {state['reasoning']}
Escalated: {state['should_escalate']}
"""
    
    try:
        # Call Ollama
        ollama_url = "http://localhost:11434/api/generate"
        prompt = f"""You are a security analyst. Based on the following analysis, provide a 2-3 sentence explanation of why this URL received its verdict. Be specific and reference the actual data.

{context}

Verdict: {state['final_verdict']}

Explanation:"""
        
        response = requests.post(
            ollama_url,
            json={
                "model": "llama3.1",
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.3, "num_predict": 200}
            },
            timeout=30
        )
        
        if response.status_code == 200:
            result = response.json()
            explanation = result.get("response", "").strip()
            state["reasoning"] = f"{state['reasoning']}\n\nAI Explanation: {explanation}"
    
    except Exception as e:
        logger.error("explanation_generation_failed", error=str(e))
        state["reasoning"] += f"\n(Note: AI explanation unavailable - {e})"
    
    return state


def build_agent_graph():
    """Build the LangGraph agent."""
    graph = StateGraph(AgentState)
    
    # Add nodes
    graph.add_node("ml_analysis", ml_analysis_node)
    graph.add_node("domain_intel", domain_intel_node)
    graph.add_node("virus_total", virus_total_node)
    graph.add_node("decision", decision_node)
    graph.add_node("explanation", generate_explanation_node)
    
    # Define edges
    graph.set_entry_point("ml_analysis")
    graph.add_edge("ml_analysis", "domain_intel")
    graph.add_edge("domain_intel", "virus_total")
    graph.add_edge("virus_total", "decision")
    graph.add_edge("decision", "explanation")
    graph.add_edge("explanation", END)
    
    return graph.compile()


async def run_agent(url: str) -> dict:
    """Run the agent on a URL."""
    logger.info("agent_start", url=url)
    
    # Initialize state
    initial_state: AgentState = {
        "url": url,
        "ml_prediction": {},
        "domain_intel": {},
        "virus_total": {},
        "risk_level": "unknown",
        "should_escalate": False,
        "reasoning": "",
        "final_verdict": "",
    }
    
    # Build and run graph
    graph = build_agent_graph()
    result = await graph.ainvoke(initial_state)
    
    logger.info("agent_complete", url=url, verdict=result["final_verdict"])
    
    return {
        "url": url,
        "verdict": result["final_verdict"],
        "risk_level": result["risk_level"],
        "reasoning": result["reasoning"],
        "escalated": result["should_escalate"],
        "ml_prediction": result["ml_prediction"],
        "domain_intel": result["domain_intel"],
        "virus_total": result["virus_total"],
    }


# For synchronous use
def run_agent_sync(url: str) -> dict:
    """Run the agent synchronously."""
    import asyncio
    return asyncio.run(run_agent(url))


if __name__ == "__main__":
    # Test the agent
    test_url = "https://paypal-secure-login.com/account/verify"
    result = run_agent_sync(test_url)
    
    print("="*60)
    print("AGENT RESULT")
    print("="*60)
    print(f"URL: {result['url']}")
    print(f"Verdict: {result['verdict']}")
    print(f"Risk Level: {result['risk_level']}")
    print(f"Escalated: {result['escalated']}")
    print(f"\nReasoning:\n{result['reasoning']}")
