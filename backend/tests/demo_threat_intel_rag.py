"""
Demo: Threat Intelligence RAG System
------------------------------------
Demonstrates the RAG system with real threat intelligence sources:
- OpenPhish feed entries
- MITRE ATT&CK technique descriptions
- Real incident writeups
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.threat_intel_rag import (
    get_threat_intel_rag,
    initialize_threat_intel_db,
    fetch_openphish_feed,
    get_mitre_attack_phishing_techniques,
    get_sample_incident_writeups
)
from services.langgraph_agent import analyze_url_with_langgraph
import json


def demo_rag_initialization():
    """Demonstrate RAG system initialization with threat intel sources."""
    print("=" * 80)
    print("DEMO: Threat Intelligence RAG System Initialization")
    print("=" * 80)
    
    print("\n1. Initializing ChromaDB vector database...")
    print("-" * 80)
    
    # Initialize RAG system
    rag = initialize_threat_intel_db()
    
    # Show collection stats
    stats = rag.get_collection_stats()
    print(f"\n2. Collection Statistics:")
    print("-" * 80)
    print(f"   Total entries: {stats['total_entries']}")
    print(f"   Collection name: {stats['collection_name']}")
    print(f"   Embedding model: {stats['embedding_model']}")
    print(f"   Persist directory: {stats['persist_dir']}")
    
    return rag


def demo_threat_intel_queries(rag):
    """Demonstrate querying threat intelligence."""
    print("\n\n" + "=" * 80)
    print("DEMO: Threat Intelligence Queries")
    print("=" * 80)
    
    # Query 1: PayPal phishing
    print("\n1. Query: 'paypal login phishing'")
    print("-" * 80)
    results = rag.query_threat_intel("paypal login phishing", n_results=3)
    print(f"   Found {len(results)} relevant results:")
    for i, result in enumerate(results):
        print(f"\n   {i+1}. Source: {result['metadata'].get('source', 'unknown')}")
        print(f"      Document: {result['document'][:100]}...")
        print(f"      Distance: {result['distance']:.4f}")
    
    # Query 2: Spearphishing techniques
    print("\n2. Query: 'spearphishing attack techniques' (MITRE ATT&CK)")
    print("-" * 80)
    results = rag.query_threat_intel("spearphishing attack techniques", n_results=3, source_filter="mitre_attack")
    print(f"   Found {len(results)} MITRE ATT&CK techniques:")
    for i, result in enumerate(results):
        print(f"\n   {i+1}. {result['metadata'].get('name', 'Unknown')}")
        print(f"      ID: {result['metadata'].get('technique_id', 'N/A')}")
        print(f"      Description: {result['document'][:150]}...")
    
    # Query 3: Incident writeups
    print("\n3. Query: 'business email compromise' (Incident Writeups)")
    print("-" * 80)
    results = rag.query_threat_intel("business email compromise", n_results=2, source_filter="incident_writeup")
    print(f"   Found {len(results)} incident writeups:")
    for i, result in enumerate(results):
        print(f"\n   {i+1}. {result['metadata'].get('title', 'Unknown')}")
        print(f"      Attack type: {result['metadata'].get('attack_type', 'N/A')}")
        print(f"      Date: {result['metadata'].get('date', 'N/A')}")
        print(f"      Description: {result['document'][:150]}...")


def demo_agent_with_rag():
    """Demonstrate agent using RAG for decision making."""
    print("\n\n" + "=" * 80)
    print("DEMO: Agent with RAG-Enhanced Decision Making")
    print("=" * 80)
    
    # Test URL that matches threat intel patterns
    test_url = "http://secure-login-paypal.com/verify"
    
    print(f"\n1. Analyzing URL: {test_url}")
    print("-" * 80)
    print("   This URL matches patterns in the threat intelligence database")
    print("   (similar to known PayPal phishing URLs)")
    
    print("\n2. Running LangGraph agent with RAG tools...")
    print("-" * 80)
    
    result = analyze_url_with_langgraph(test_url)
    
    print(f"\n3. Agent Decision:")
    print("-" * 80)
    print(f"   Decision: {result['decision']}")
    print(f"   Reasoning: {result['reasoning']}")
    
    print(f"\n4. Tools Called:")
    print("-" * 80)
    for tool in result['tools_called']:
        print(f"   - {tool}")
    
    print(f"\n5. Threat Intel Results:")
    print("-" * 80)
    tool_results = result.get('tool_results', {})
    
    if 'search_similar_phishing' in tool_results:
        phishing_result = tool_results['search_similar_phishing']
        print(f"   Similar phishing URLs found: {phishing_result.get('result', {}).get('count', 0)}")
        if phishing_result.get('result', {}).get('similar_urls'):
            for url in phishing_result['result']['similar_urls'][:3]:
                print(f"     - {url}")
    
    if 'get_attack_techniques' in tool_results:
        tech_result = tool_results['get_attack_techniques']
        print(f"\n   Attack techniques found: {tech_result.get('result', {}).get('count', 0)}")
        if tech_result.get('result', {}).get('techniques'):
            for tech in tech_result['result']['techniques'][:2]:
                print(f"     - {tech['metadata'].get('name', 'Unknown')}")
    
    if 'search_incident_writeups' in tool_results:
        incident_result = tool_results['search_incident_writeups']
        print(f"\n   Similar incidents found: {incident_result.get('result', {}).get('count', 0)}")
        if incident_result.get('result', {}).get('incidents'):
            for incident in incident_result['result']['incidents'][:2]:
                print(f"     - {incident['metadata'].get('title', 'Unknown')}")


def demo_rag_vs_no_rag():
    """Compare agent decisions with and without RAG."""
    print("\n\n" + "=" * 80)
    print("DEMO: RAG vs No-RAG Decision Comparison")
    print("=" * 80)
    
    test_url = "http://apple-id-verify.com/login"
    
    print(f"\n1. URL Analysis: {test_url}")
    print("-" * 80)
    print("   This URL is a typosquatting attempt on apple.com")
    
    print("\n2. With RAG (Threat Intel):")
    print("-" * 80)
    result_with_rag = analyze_url_with_langgraph(test_url)
    print(f"   Decision: {result_with_rag['decision']}")
    print(f"   Reasoning: {result_with_rag['reasoning']}")
    
    # Check if RAG tools were used
    rag_used = any('search_' in tool or 'get_attack' in tool for tool in result_with_rag['tools_called'])
    print(f"   RAG tools used: {rag_used}")
    
    if rag_used:
        print("\n   Threat Intel Context:")
        tool_results = result_with_rag.get('tool_results', {})
        if 'search_similar_phishing' in tool_results:
            similar_count = tool_results['search_similar_phishing'].get('result', {}).get('count', 0)
            print(f"     Similar phishing URLs: {similar_count}")
        if 'get_attack_techniques' in tool_results:
            tech_count = tool_results['get_attack_techniques'].get('result', {}).get('count', 0)
            print(f"     Relevant techniques: {tech_count}")
    
    print("\n3. Key Benefits of RAG:")
    print("-" * 80)
    print("   - Pattern recognition from known phishing URLs")
    print("   - MITRE ATT&CK technique mapping")
    print("   - Real-world incident context")
    print("   - Enhanced decision accuracy")


def main():
    """Run all RAG demos."""
    try:
        # Demo 1: RAG initialization
        rag = demo_rag_initialization()
        
        # Demo 2: Threat intel queries
        demo_threat_intel_queries(rag)
        
        # Demo 3: Agent with RAG
        demo_agent_with_rag()
        
        # Demo 4: RAG vs no-RAG comparison
        demo_rag_vs_no_rag()
        
        print("\n\n" + "=" * 80)
        print("RAG DEMO COMPLETE")
        print("=" * 80)
        print("\nKey Takeaways:")
        print("- ChromaDB vector database stores threat intelligence")
        print("- OpenPhish, MITRE ATT&CK, and incident writeups ingested")
        print("- Agent uses RAG tools to query threat intel")
        print("- Enhanced decision making with real-world context")
        print("- Pattern recognition beyond ML model capabilities")
        
    except Exception as e:
        print(f"\n❌ Demo failed: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
