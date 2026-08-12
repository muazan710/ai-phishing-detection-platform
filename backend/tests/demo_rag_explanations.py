"""
Demo: RAG-Enhanced Agent Explanations
------------------------------------
Demonstrates the agent citing phishing campaigns and attack techniques
in its explanations, not just restating ML features.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.threat_intel_rag import initialize_threat_intel_db
from services.langgraph_agent import analyze_url_with_langgraph
import json


def demo_rag_enhanced_explanations():
    """Demonstrate agent explanations with threat intel citations."""
    print("=" * 80)
    print("DEMO: RAG-Enhanced Agent Explanations")
    print("=" * 80)
    
    # Initialize threat intel database
    print("\n1. Initializing threat intelligence database...")
    print("-" * 80)
    rag = initialize_threat_intel_db()
    
    # Test URLs that should match threat intel patterns
    test_cases = [
        {
            "url": "http://secure-login-paypal.com/verify",
            "description": "Paypal phishing - should match OpenPhish feed"
        },
        {
            "url": "http://apple-id-verify.com/login",
            "description": "Apple typosquatting - should match attack techniques"
        },
        {
            "url": "http://microsoft-account-security.net/signin",
            "description": "Microsoft impersonation - should match incidents"
        }
    ]
    
    for i, test_case in enumerate(test_cases, 1):
        url = test_case["url"]
        description = test_case["description"]
        
        print(f"\n\n{i}. Test Case: {description}")
        print("=" * 80)
        print(f"URL: {url}")
        print("-" * 80)
        
        # Analyze with agent
        result = analyze_url_with_langgraph(url)
        
        # Show decision
        print(f"\nDecision: {result['decision']}")
        
        # Show enhanced reasoning
        print(f"\nEnhanced Reasoning:")
        print("-" * 80)
        print(result['reasoning'])
        
        # Show threat intel citations
        print(f"\nThreat Intelligence Citations:")
        print("-" * 80)
        citations = result.get('threat_intel_citations', {})
        
        if citations.get('similar_phishing_urls'):
            print(f"\nSimilar Phishing URLs (OpenPhish):")
            for url in citations['similar_phishing_urls']:
                print(f"  - {url}")
        else:
            print("\nNo similar phishing URLs found")
        
        if citations.get('attack_techniques'):
            print(f"\nMITRE ATT&CK Techniques:")
            for tech in citations['attack_techniques']:
                print(f"  - {tech['id']}: {tech['name']}")
                print(f"    Tactics: {tech['tactics']}")
        else:
            print("\nNo attack techniques found")
        
        if citations.get('related_incidents'):
            print(f"\nRelated Real-World Incidents:")
            for incident in citations['related_incidents']:
                print(f"  - {incident['title']}")
                print(f"    Attack Type: {incident['attack_type']}")
                print(f"    Date: {incident['date']}")
        else:
            print("\nNo related incidents found")
        
        # Show tools called
        print(f"\nTools Called:")
        print("-" * 80)
        for tool in result['tools_called']:
            print(f"  - {tool}")


def demo_before_after_comparison():
    """Compare explanations before and after RAG integration."""
    print("\n\n" + "=" * 80)
    print("DEMO: Before vs After RAG Integration")
    print("=" * 80)
    
    url = "http://secure-login-paypal.com/verify"
    
    print(f"\nURL: {url}")
    print("-" * 80)
    
    print("\nBEFORE RAG (ML Features Only):")
    print("-" * 80)
    print("Reasoning: The model classified this URL as phishing with 85% confidence.")
    print("Features: High entropy, suspicious TLD, newly registered domain.")
    print("Decision: BLOCK")
    
    print("\nAFTER RAG (Threat Intel Citations):")
    print("-" * 80)
    
    # Get actual RAG-enhanced result
    result = analyze_url_with_langgraph(url)
    
    print(f"Reasoning: {result['reasoning']}")
    print(f"Decision: {result['decision']}")
    
    print("\nThreat Intel Citations:")
    print("-" * 80)
    citations = result.get('threat_intel_citations', {})
    
    if citations.get('similar_phishing_urls'):
        print(f"Similar Phishing URLs: {citations['similar_phishing_urls']}")
    if citations.get('attack_techniques'):
        print(f"Attack Techniques: {[t['name'] for t in citations['attack_techniques']]}")
    if citations.get('related_incidents'):
        print(f"Related Incidents: {[i['title'] for i in citations['related_incidents']]}")
    
    print("\nKey Difference:")
    print("-" * 80)
    print("BEFORE: Generic feature-based explanation")
    print("AFTER: Specific threat intelligence with campaign associations")


def demo_explanation_quality():
    """Demonstrate the quality improvement in explanations."""
    print("\n\n" + "=" * 80)
    print("DEMO: Explanation Quality Analysis")
    print("=" * 80)
    
    test_url = "http://apple-id-verify.com/login"
    
    print(f"\nURL: {test_url}")
    print("-" * 80)
    
    result = analyze_url_with_langgraph(test_url)
    
    print("\nExplanation Components:")
    print("-" * 80)
    
    # Break down the reasoning
    reasoning = result['reasoning']
    components = reasoning.split('. ')
    
    print(f"Total Components: {len(components)}")
    for i, component in enumerate(components, 1):
        print(f"\n{i}. {component}")
    
    print("\nCitation Sources:")
    print("-" * 80)
    citations = result.get('threat_intel_citations', {})
    
    sources = []
    if citations.get('similar_phishing_urls'):
        sources.append(f"OpenPhish ({len(citations['similar_phishing_urls'])} URLs)")
    if citations.get('attack_techniques'):
        sources.append(f"MITRE ATT&CK ({len(citations['attack_techniques'])} techniques)")
    if citations.get('related_incidents'):
        sources.append(f"Incident Writeups ({len(citations['related_incidents'])} incidents)")
    
    if sources:
        print("Cited Sources:")
        for source in sources:
            print(f"  - {source}")
    else:
        print("No external sources cited")
    
    print("\nExplanation Quality Metrics:")
    print("-" * 80)
    print(f"Specificity: {'High' if len(sources) > 0 else 'Low'}")
    print(f"External References: {len(sources)}")
    print(f"Actionable Intelligence: {'Yes' if len(sources) > 0 else 'No'}")
    print(f"Pattern Recognition: {'Yes' if citations.get('similar_phishing_urls') else 'No'}")


def main():
    """Run all RAG explanation demos."""
    try:
        # Demo 1: RAG-enhanced explanations
        demo_rag_enhanced_explanations()
        
        # Demo 2: Before/after comparison
        demo_before_after_comparison()
        
        # Demo 3: Explanation quality analysis
        demo_explanation_quality()
        
        print("\n\n" + "=" * 80)
        print("RAG-ENHANCED EXPLANATIONS DEMO COMPLETE")
        print("=" * 80)
        print("\nKey Improvements:")
        print("- Agent now cites specific phishing campaigns from OpenPhish")
        print("- References MITRE ATT&CK techniques for attack mapping")
        print("- Links to real-world incident writeups for context")
        print("- Explanations are evidence-based, not just feature-based")
        print("- Decision reasoning includes threat intelligence sources")
        
    except Exception as e:
        print(f"\n❌ Demo failed: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
