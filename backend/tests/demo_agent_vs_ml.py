"""
Demo: Agent vs ML Decision Difference
------------------------------------
Demonstrates a case where the LangGraph agent makes a different decision
than the raw ML output by using additional evidence and memory context.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.prediction_service import predict_url
from services.langgraph_agent import analyze_url_with_langgraph
from services.agent_memory import get_agent_memory, reset_agent_memory
import json


def demo_agent_vs_ml():
    """
    Demo showing agent making different decision than ML.
    
    Scenario: URL with medium ML confidence but clean external signals
    """
    print("=" * 80)
    print("DEMO: Agent vs ML Decision Difference")
    print("=" * 80)
    
    # Reset memory for clean demo
    reset_agent_memory()
    memory = get_agent_memory()
    
    # Pre-populate memory with some safe analyses for the domain
    print("\n1. Pre-populating memory with safe domain history...")
    memory.store_analysis(
        url="http://example-secure.com/login",
        decision="ALLOW",
        confidence=0.25,
        reasoning="Legitimate login page with proper SSL",
        features={"domain_age_days": 180, "has_ssl": True},
        tools_used=["feature_analysis", "whois_lookup"]
    )
    
    memory.store_analysis(
        url="http://example-secure.com/account",
        decision="ALLOW",
        confidence=0.30,
        reasoning="Legitimate account page",
        features={"domain_age_days": 180, "has_ssl": True},
        tools_used=["feature_analysis", "whois_lookup"]
    )
    
    memory.store_analysis(
        url="http://example-secure.com/profile",
        decision="ALLOW",
        confidence=0.28,
        reasoning="Legitimate profile page",
        features={"domain_age_days": 180, "has_ssl": True},
        tools_used=["feature_analysis", "whois_lookup"]
    )
    
    print(f"   Memory populated with {len(memory.memory)} analyses")
    
    # Test URL: Medium ML confidence but should be safe based on context
    test_url = "http://example-secure.com/verify-account"
    
    print(f"\n2. Analyzing URL: {test_url}")
    print("-" * 80)
    
    # Get ML-only prediction (from prediction service)
    print("\n3. ML Model Prediction (without agent):")
    print("-" * 80)
    ml_result = predict_url(test_url)
    
    print(f"   Prediction: {ml_result['prediction']}")
    print(f"   Confidence: {ml_result['confidence']:.2%}")
    print(f"   Risk Level: {ml_result['risk_level']}")
    print(f"   Decision Factors: {ml_result.get('decision_factors', [])}")
    
    # Get agent prediction
    print("\n4. LangGraph Agent Prediction (with memory + tools):")
    print("-" * 80)
    agent_result = analyze_url_with_langgraph(test_url)
    
    print(f"   Agent Decision: {agent_result['decision']}")
    print(f"   Agent Reasoning: {agent_result['reasoning']}")
    print(f"   Tools Called: {agent_result['tools_called']}")
    
    # Show memory context
    print("\n5. Memory Context Used by Agent:")
    print("-" * 80)
    context = agent_result.get('memory_context', {})
    print(f"   Similar URLs Seen: {len(context.get('similar_urls', []))}")
    print(f"   Domain Analyses: {context.get('domain_analyses', 0)}")
    print(f"   Decision Pattern: {context.get('decision_pattern', {})}")
    
    if context.get('similar_urls'):
        print("\n   Similar URLs:")
        for similar in context['similar_urls'][:3]:
            print(f"     - {similar['url']}: {similar['decision']} (confidence: {similar['confidence']:.2f})")
    
    # Compare decisions
    print("\n6. Decision Comparison:")
    print("-" * 80)
    
    ml_decision = "BLOCK" if ml_result['risk_level'] in ['high_risk', 'suspicious'] else "ALLOW"
    agent_decision = agent_result['decision']
    
    print(f"   ML Decision: {ml_decision}")
    print(f"   Agent Decision: {agent_decision}")
    
    if ml_decision != agent_decision:
        print("\n   ✅ DECISION DIFFERENCE DETECTED!")
        print(f"   The agent made a different decision than the ML model.")
        print(f"   ML: {ml_decision} vs Agent: {agent_decision}")
        
        # Explain why
        print("\n7. Why the Agent Made a Different Decision:")
        print("-" * 80)
        print("   The agent considered:")
        print("   - Memory context: Domain has history of safe URLs")
        print("   - Tool results: WHOIS, VirusTotal, feature analysis")
        print("   - Decision pattern: Recent ALLOW decisions for this domain")
        print("   - Evidence synthesis: Combined all sources, not just ML")
    else:
        print("\n   ⚠️ Decisions aligned (ML and Agent agreed)")
    
    # Show tool execution details
    print("\n8. Tool Execution Details:")
    print("-" * 80)
    tool_results = agent_result.get('tool_results', {})
    
    for tool_name, result in tool_results.items():
        print(f"\n   {tool_name}:")
        if 'result' in result:
            for key, value in result['result'].items():
                if key not in ['raw_features']:
                    print(f"     {key}: {value}")
        else:
            print(f"     {result}")
    
    print("\n" + "=" * 80)
    print("DEMO COMPLETE")
    print("=" * 80)


def demo_edge_case():
    """
    Demo showing agent handling an edge case where ML is uncertain.
    
    Scenario: URL with conflicting signals (ML says safe, but suspicious features)
    """
    print("\n\n" + "=" * 80)
    print("DEMO: Edge Case - Conflicting Signals")
    print("=" * 80)
    
    # Reset memory
    reset_agent_memory()
    memory = get_agent_memory()
    
    # Test URL with conflicting signals
    test_url = "http://secure-login-paypal.com/verify"
    
    print(f"\n1. Analyzing URL: {test_url}")
    print("-" * 80)
    print("   This URL has conflicting signals:")
    print("   - ML might say 'safe' (low confidence)")
    print("   - But it's a typosquatting attempt on 'paypal.com'")
    print("   - Agent should detect this and escalate/block")
    
    print("\n2. ML Model Prediction:")
    print("-" * 80)
    ml_result = predict_url(test_url)
    
    print(f"   Prediction: {ml_result['prediction']}")
    print(f"   Confidence: {ml_result['confidence']:.2%}")
    print(f"   Risk Level: {ml_result['risk_level']}")
    
    print("\n3. LangGraph Agent Prediction:")
    print("-" * 80)
    agent_result = analyze_url_with_langgraph(test_url)
    
    print(f"   Agent Decision: {agent_result['decision']}")
    print(f"   Agent Reasoning: {agent_result['reasoning']}")
    print(f"   Tools Called: {agent_result['tools_called']}")
    
    print("\n4. Decision Comparison:")
    print("-" * 80)
    
    ml_decision = "BLOCK" if ml_result['risk_level'] in ['high_risk', 'suspicious'] else "ALLOW"
    agent_decision = agent_result['decision']
    
    print(f"   ML Decision: {ml_decision}")
    print(f"   Agent Decision: {agent_decision}")
    
    if ml_decision != agent_decision:
        print("\n   ✅ AGENT CAUGHT WHAT ML MISSED!")
        print(f"   ML: {ml_decision} vs Agent: {agent_decision}")
        print("   The agent detected typosquatting that ML missed")
    else:
        print("\n   Both ML and Agent detected the threat")
    
    print("\n" + "=" * 80)


if __name__ == "__main__":
    try:
        demo_agent_vs_ml()
        demo_edge_case()
    except Exception as e:
        print(f"\n❌ Demo failed: {e}")
        import traceback
        traceback.print_exc()
