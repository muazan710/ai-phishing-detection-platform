"""
LangGraph Security Agent
------------------------
A tool-using AI agent that can decide whether to escalate, block, or allow URLs
based on multiple information sources (WHOIS, VirusTotal, feature analysis).
"""

from typing import TypedDict, Annotated, Sequence
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode
from langchain_core.messages import HumanMessage, AIMessage, SystemMessage
from langchain_core.tools import tool
import operator

from services.agent_tools import AVAILABLE_TOOLS


class AgentState(TypedDict):
    """State for the security agent."""
    messages: Annotated[Sequence, operator.add]
    url: str
    decision: str
    tools_called: list[str]
    reasoning: str


def create_security_agent():
    """Create a LangGraph security agent."""
    
    # Define tools
    @tool
    def whois_lookup(url: str) -> str:
        """Perform WHOIS lookup on the domain."""
        from services.agent_tools import whois_lookup_tool
        result = whois_lookup_tool(url)
        return json.dumps(result)
    
    @tool
    def virustotal_check(url: str) -> str:
        """Check URL reputation with VirusTotal."""
        from services.agent_tools import virustotal_check_tool
        result = virustotal_check_tool(url)
        return json.dumps(result)
    
    @tool
    def feature_analysis(url: str) -> str:
        """Analyze URL features with the ML model."""
        from services.agent_tools import feature_analysis_tool
        result = feature_analysis_tool(url)
        return json.dumps(result)
    
    @tool
    def escalate_risk(url: str, reason: str) -> str:
        """Escalate URL for manual review."""
        from services.agent_tools import escalate_risk_tool
        result = escalate_risk_tool(url, reason)
        return json.dumps(result)
    
    @tool
    def block_url(url: str, reason: str) -> str:
        """Block the URL."""
        from services.agent_tools import block_url_tool
        result = block_url_tool(url, reason)
        return json.dumps(result)
    
    @tool
    def allow_url(url: str, reason: str) -> str:
        """Allow the URL."""
        from services.agent_tools import allow_url_tool
        result = allow_url_tool(url, reason)
        return json.dumps(result)
    
    tools = [whois_lookup, virustotal_check, feature_analysis, escalate_risk, block_url, allow_url]
    tool_node = ToolNode(tools)
    
    # Agent logic
    def should_continue(state: AgentState) -> str:
        """Decide whether to continue calling tools or end."""
        messages = state["messages"]
        last_message = messages[-1]
        
        # If the last message is a tool call, continue to tools
        if last_message.tool_calls:
            return "tools"
        
        # If a decision was made, end
        if "decision" in state and state["decision"]:
            return END
        
        # Otherwise, continue to agent
        return "agent"
    
    def call_model(state: AgentState):
        """Call the LLM to decide on next action."""
        messages = state["messages"]
        
        # System prompt for the agent
        system_prompt = """You are a security agent for phishing URL detection. Your job is to analyze URLs and decide whether to BLOCK, ALLOW, or ESCALATE them for manual review.

Available tools:
- whois_lookup: Get domain information (age, registrar, DNS records)
- virustotal_check: Check URL reputation with VirusTotal
- feature_analysis: Analyze URL features with the ML model
- escalate_risk: Escalate URL for manual review
- block_url: Block the URL
- allow_url: Allow the URL

Decision criteria:
- BLOCK if: High phishing confidence (>0.8), VirusTotal positive, or suspicious domain characteristics
- ALLOW if: Low phishing confidence (<0.3), VirusTotal clean, and legitimate domain characteristics
- ESCALATE if: Medium confidence (0.3-0.8), conflicting signals, or uncertain

Always use tools to gather information before making a decision. Explain your reasoning."""
        
        # For now, use a simple rule-based approach since we don't have Ollama set up
        # In production, this would call a self-hosted LLM via Ollama
        last_message = messages[-1]
        
        # Simple rule-based decision (placeholder for LLM)
        if "feature_analysis" in state.get("tools_called", []):
            # If we've done feature analysis, make a decision
            for msg in reversed(messages):
                if isinstance(msg, AIMessage) and "feature_analysis" in str(msg.content):
                    # Extract confidence from feature analysis
                    try:
                        import json
                        result = json.loads(msg.content)
                        confidence = result.get("result", {}).get("confidence", 0.5)
                        
                        if confidence > 0.8:
                            decision = "BLOCK"
                            reasoning = f"High phishing confidence ({confidence:.2f})"
                        elif confidence < 0.3:
                            decision = "ALLOW"
                            reasoning = f"Low phishing confidence ({confidence:.2f})"
                        else:
                            decision = "ESCALATE"
                            reasoning = f"Medium confidence ({confidence:.2f}), requires manual review"
                        
                        state["decision"] = decision
                        state["reasoning"] = reasoning
                        
                        return {"messages": [AIMessage(content=f"Decision: {decision}. Reasoning: {reasoning}")]}
                    except:
                        pass
        
        # Default: call feature analysis
        return {"messages": [AIMessage(content="", tool_calls=[{"name": "feature_analysis", "args": {"url": state["url"]}, "id": "1"}])]}
    
    def tool_node_wrapper(state: AgentState):
        """Wrapper for tool node."""
        result = tool_node(state)
        # Track tools called
        if "tools_called" not in state:
            state["tools_called"] = []
        state["tools_called"].append("tool_execution")
        return result
    
    # Build the graph
    workflow = StateGraph(AgentState)
    
    workflow.add_node("agent", call_model)
    workflow.add_node("tools", tool_node_wrapper)
    
    workflow.set_entry_point("agent")
    workflow.add_conditional_edges("agent", should_continue)
    workflow.add_edge("tools", "agent")
    
    return workflow.compile()


def analyze_url_with_agent(url: str) -> dict:
    """
    Analyze a URL using the LangGraph security agent.
    
    Args:
        url: URL to analyze
        
    Returns:
        dict: Agent decision and reasoning
    """
    agent = create_security_agent()
    
    initial_state = {
        "messages": [HumanMessage(content=f"Analyze this URL: {url}")],
        "url": url,
        "decision": "",
        "tools_called": [],
        "reasoning": ""
    }
    
    # Run the agent
    final_state = agent.invoke(initial_state)
    
    return {
        "url": url,
        "decision": final_state.get("decision", "UNKNOWN"),
        "reasoning": final_state.get("reasoning", ""),
        "tools_called": final_state.get("tools_called", []),
        "messages": [str(msg) for msg in final_state.get("messages", [])]
    }


# For testing
if __name__ == "__main__":
    test_urls = [
        "http://example.com",
        "http://secure-login-paypal.com/account/verify",
        "https://www.google.com/search?q=test"
    ]
    
    for url in test_urls:
        print(f"\nAnalyzing: {url}")
        result = analyze_url_with_agent(url)
        print(f"Decision: {result['decision']}")
        print(f"Reasoning: {result['reasoning']}")
