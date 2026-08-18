"""
Test script to verify LangGraph execution loop fix
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from services.langgraph_agent import analyze_url_with_agent
import json

# Test URLs
test_urls = [
    "http://example.com",
    "https://www.google.com"
]

print("Testing LangGraph Agent Fix")
print("=" * 60)

for url in test_urls:
    print(f"\nTesting: {url}")
    print("-" * 60)
    
    try:
        result = analyze_url_with_agent(url)
        
        print(f"Decision: {result.get('decision', 'ERROR')}")
        print(f"Reasoning: {result.get('reasoning', 'N/A')[:200]}...")
        print(f"Tools Called: {result.get('tools_called', [])}")
        print(f"Iteration Count: {result.get('iteration_count', 'N/A')}")
        
        if 'error' in result:
            print(f"Error: {result['error']}")
        else:
            print("✅ Agent completed successfully")
            
    except Exception as e:
        print(f"❌ Test failed: {str(e)}")
        import traceback
        traceback.print_exc()

print("\n" + "=" * 60)
print("Test Complete")
