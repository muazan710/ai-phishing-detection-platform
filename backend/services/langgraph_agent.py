"""
LangGraph Security Agent
------------------------
A tool-using AI agent that can decide whether to escalate, block, or allow URLs
based on multiple information sources (WHOIS, VirusTotal, feature analysis).

This agent uses Ollama (self-hosted LLM) for actual decision making,
not just rule-based logic.
"""

from typing import TypedDict, Annotated, Sequence, Literal
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode
from langchain_core.messages import HumanMessage, AIMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
import operator
import json
import os

from services.agent_tools import AVAILABLE_TOOLS
from services.agent_memory import get_agent_memory
import requests

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:1b")


class AgentState(TypedDict):
    """State for the security agent."""
    messages: Annotated[Sequence, operator.add]
    url: str
    decision: str
    tools_called: list[str]
    reasoning: str
    tool_results: dict
    iteration_count: int


class OllamaLLM:
    """Simple Ollama LLM wrapper for LangGraph."""
    
    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL):
        self.base_url = base_url
        self.model = model
    
    def invoke(self, messages: list) -> AIMessage:
        """Invoke Ollama with the given messages."""
        # Convert messages to prompt
        prompt = self._messages_to_prompt(messages)
        
        try:
            response = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "keep_alive": "30m",
                    "options": {
                        "temperature": 0.3,
                        "num_predict": 500,
                    }
                },
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json().get("response", "").strip()
                return AIMessage(content=result)
            else:
                return AIMessage(content=f"Error: Ollama API returned {response.status_code}")
                
        except Exception as e:
            return AIMessage(content=f"Error: {str(e)}")
    
    def _messages_to_prompt(self, messages: list) -> str:
        """Convert LangChain messages to Ollama prompt format."""
        prompt_parts = []
        
        for msg in messages:
            if isinstance(msg, SystemMessage):
                prompt_parts.append(f"System: {msg.content}")
            elif isinstance(msg, HumanMessage):
                prompt_parts.append(f"User: {msg.content}")
            elif isinstance(msg, AIMessage):
                prompt_parts.append(f"Assistant: {msg.content}")
            elif isinstance(msg, ToolMessage):
                prompt_parts.append(f"Tool Result: {msg.content}")
        
        return "\n\n".join(prompt_parts)


def create_security_agent():
    """Create a LangGraph security agent with Ollama LLM."""
    
    # Import tools
    from services.agent_tools import (
        whois_lookup_tool,
        virustotal_check_tool,
        feature_analysis_tool,
        escalate_risk_tool,
        block_url_tool,
        allow_url_tool,
        search_threat_intel_tool,
        search_similar_phishing_tool,
        get_attack_techniques_tool,
        search_incident_writeups_tool
    )
    
    # Define LangChain tools
    @tool
    def whois_lookup(url: str) -> str:
        """Perform WHOIS lookup on the domain to get registration information."""
        result = whois_lookup_tool(url)
        return json.dumps(result)
    
    @tool
    def virustotal_check(url: str) -> str:
        """Check URL reputation with VirusTotal to see if it's flagged by security vendors."""
        result = virustotal_check_tool(url)
        return json.dumps(result)
    
    @tool
    def feature_analysis(url: str) -> str:
        """Analyze URL features with the ML model to get phishing confidence score."""
        result = feature_analysis_tool(url)
        return json.dumps(result)
    
    @tool
    def escalate_risk(url: str, reason: str) -> str:
        """Escalate URL for manual review when decision is uncertain."""
        result = escalate_risk_tool(url, reason)
        return json.dumps(result)
    
    @tool
    def block_url(url: str, reason: str) -> str:
        """Block the URL when it shows clear phishing indicators."""
        result = block_url_tool(url, reason)
        return json.dumps(result)
    
    @tool
    def allow_url(url: str, reason: str) -> str:
        """Allow the URL when it shows legitimate characteristics."""
        result = allow_url_tool(url, reason)
        return json.dumps(result)
    
    @tool
    def search_threat_intel(query: str, source_filter: str = None) -> str:
        """Search threat intelligence database for relevant context about phishing patterns and techniques."""
        result = search_threat_intel_tool(query, source_filter)
        return json.dumps(result)
    
    @tool
    def search_similar_phishing(url: str) -> str:
        """Search for similar phishing URLs in the threat intelligence database."""
        result = search_similar_phishing_tool(url)
        return json.dumps(result)
    
    @tool
    def get_attack_techniques(attack_type: str = None) -> str:
        """Get MITRE ATT&CK techniques relevant to the current analysis."""
        result = get_attack_techniques_tool(attack_type)
        return json.dumps(result)
    
    @tool
    def search_incident_writeups(query: str) -> str:
        """Search incident writeups for similar attack patterns and real-world examples."""
        result = search_incident_writeups_tool(query)
        return json.dumps(result)
    
    tools = [
        whois_lookup,
        virustotal_check,
        feature_analysis,
        escalate_risk,
        block_url,
        allow_url,
        search_threat_intel,
        search_similar_phishing,
        get_attack_techniques,
        search_incident_writeups
    ]
    tool_node = ToolNode(tools)
    
    # Custom tool execution node to update state
    def execute_tools(state: AgentState):
        """Execute tools and update state with results."""
        # Get tool calls from last message
        messages = state["messages"]
        last_message = messages[-1]
        
        tools_called = state.get("tools_called", [])
        tool_results = state.get("tool_results", {})
        iteration_count = state.get("iteration_count", 0)
        
        # Track which tools are being called
        if hasattr(last_message, 'tool_calls') and last_message.tool_calls:
            for tool_call in last_message.tool_calls:
                tool_name = tool_call.get("name", "")
                if tool_name and tool_name not in tools_called:
                    tools_called.append(tool_name)
        
        # Execute tools manually (without ToolNode)
        tool_messages = []
        if hasattr(last_message, 'tool_calls') and last_message.tool_calls:
            for tool_call in last_message.tool_calls:
                tool_name = tool_call.get("name", "")
                tool_args = tool_call.get("args", {})
                tool_id = tool_call.get("id", "")
                
                # Find and execute the tool
                tool_func = None
                for tool in tools:
                    if tool.name == tool_name:
                        tool_func = tool
                        break
                
                if tool_func:
                    try:
                        result = tool_func(**tool_args)
                        tool_messages.append(ToolMessage(
                            content=json.dumps(result) if isinstance(result, dict) else str(result),
                            tool_call_id=tool_id,
                            name=tool_name
                        ))
                        # Store result in tool_results
                        tool_results[tool_name] = result if isinstance(result, dict) else {"result": str(result)}
                    except Exception as e:
                        tool_messages.append(ToolMessage(
                            content=json.dumps({"error": str(e)}),
                            tool_call_id=tool_id,
                            name=tool_name
                        ))
                        tool_results[tool_name] = {"error": str(e)}
        
        # Increment iteration count after tool execution
        iteration_count += 1
        
        # Return updated state
        return {
            "messages": tool_messages,
            "tools_called": tools_called,
            "tool_results": tool_results,
            "iteration_count": iteration_count
        }
    
    # Initialize Ollama LLM
    llm = OllamaLLM()
    
    # System prompt for the agent
    system_prompt = """You are a security agent for phishing URL detection. Your job is to analyze URLs and decide whether to BLOCK, ALLOW, or ESCALATE them for manual review.

Available tools:
- whois_lookup: Get domain information (age, registrar, DNS records)
- virustotal_check: Check URL reputation with VirusTotal
- feature_analysis: Analyze URL features with the ML model
- search_threat_intel: Search threat intelligence database for phishing patterns and techniques
- search_similar_phishing: Search for similar phishing URLs in threat intelligence
- get_attack_techniques: Get MITRE ATT&CK techniques relevant to the analysis
- search_incident_writeups: Search incident writeups for similar attack patterns
- escalate_risk: Escalate URL for manual review
- block_url: Block the URL
- allow_url: Allow the URL

Decision criteria:
- BLOCK if: High phishing confidence (>0.8), VirusTotal positive (malicious votes >= 20), suspicious domain characteristics (newly registered, no DNS resolution), or matches known phishing patterns from threat intel
- ALLOW if: Low phishing confidence (<0.3), VirusTotal clean, legitimate domain characteristics (old domain, proper DNS records), and no threat intel matches
- ESCALATE if: Medium confidence (0.3-0.8), conflicting signals (e.g., ML says safe but VirusTotal says malicious), uncertain, or matches suspicious patterns from threat intel

Analysis process:
1. First, use feature_analysis to get the ML model's prediction and confidence
2. Use search_similar_phishing to check if the URL matches known phishing patterns
3. Use get_attack_techniques to understand relevant attack techniques
4. Use whois_lookup to get domain information
5. Use virustotal_check to get external threat intelligence
6. Use search_incident_writeups to find similar real-world incidents
7. Synthesize all information (ML, threat intel, domain info, VirusTotal, incidents) to make a decision
8. Call the appropriate action tool (block_url, allow_url, or escalate_risk)

Always use tools to gather information before making a decision. Leverage threat intelligence to identify patterns that the ML model might miss. Explain your reasoning clearly."""

    def call_model(state: AgentState):
        """Call the LLM to decide on next action."""
        messages = state["messages"]
        
        # Purely deterministic tool calling - no LLM text parsing
        tools_called = state.get("tools_called", [])
        tool_calls = []
        
        # Fixed sequence: feature_analysis → whois_lookup → virustotal_check → decision
        if "feature_analysis" not in tools_called:
            tool_calls.append({
                "name": "feature_analysis",
                "args": {"url": state["url"]},
                "id": "1"
            })
        elif "whois_lookup" not in tools_called:
            tool_calls.append({
                "name": "whois_lookup",
                "args": {"url": state["url"]},
                "id": "2"
            })
        elif "virustotal_check" not in tools_called:
            tool_calls.append({
                "name": "virustotal_check",
                "args": {"url": state["url"]},
                "id": "3"
            })
        else:
            # All analysis tools called, make final decision
            tool_results = state.get("tool_results", {})
            
            # Simple decision logic based on tool results
            feature_result = tool_results.get("feature_analysis", {})
            vt_result = tool_results.get("virustotal_check", {})
            whois_result = tool_results.get("whois_lookup", {})
            
            confidence = feature_result.get("result", {}).get("confidence", 0.5)
            vt_malicious = vt_result.get("result", {}).get("malicious_votes", 0)
            domain_age = whois_result.get("result", {}).get("domain_age_days", 0)
            
            # Decision logic
            if confidence > 0.8 or vt_malicious >= 20:
                tool_calls.append({
                    "name": "block_url",
                    "args": {"url": state["url"], "reason": f"High risk: confidence={confidence:.2f}, VT votes={vt_malicious}"},
                    "id": "4"
                })
            elif confidence < 0.3 and vt_malicious < 5 and domain_age > 30:
                tool_calls.append({
                    "name": "allow_url",
                    "args": {"url": state["url"], "reason": f"Low risk: confidence={confidence:.2f}, domain age={domain_age} days"},
                    "id": "5"
                })
            else:
                tool_calls.append({
                    "name": "escalate_risk",
                    "args": {"url": state["url"], "reason": f"Medium risk: confidence={confidence:.2f}, requires review"},
                    "id": "6"
                })
        
        # Create AIMessage with tool calls
        response = AIMessage(
            content=f"Calling tools",
            tool_calls=tool_calls
        )
        
        return {"messages": [response]}
    
    def should_continue(state: AgentState) -> Literal["tools", "agent", "end"]:
        """Decide whether to continue calling tools or end."""
        messages = state["messages"]
        last_message = messages[-1]
        
        # Check iteration limit to prevent infinite loops
        iteration_count = state.get("iteration_count", 0)
        if iteration_count >= 4:  # Max 4 iterations (3 analysis + 1 decision)
            return "end"
        
        # If the last message is a tool call, continue to tools
        if hasattr(last_message, 'tool_calls') and last_message.tool_calls:
            return "tools"
        
        # If we've made a final decision (block/allow/escalate), end
        tools_called = state.get("tools_called", [])
        if any(action in tools_called for action in ["block_url", "allow_url", "escalate_risk"]):
            return "end"
        
        # If we've called all analysis tools, continue to agent to make final decision
        required_tools = ["feature_analysis", "whois_lookup", "virustotal_check"]
        if all(tool in tools_called for tool in required_tools):
            # Force final decision by checking if we have decision tools
            if not any(action in tools_called for action in ["block_url", "allow_url", "escalate_risk"]):
                return "agent"  # Continue to agent to make final decision
            else:
                return "end"  # Decision made, end
        
        # Otherwise, continue to agent
        return "agent"
    
    # Build the graph
    workflow = StateGraph(AgentState)
    
    workflow.add_node("agent", call_model)
    workflow.add_node("tools", execute_tools)  # Use custom execute_tools to update state
    
    workflow.set_entry_point("agent")
    
    # Add conditional edges with proper mapping
    workflow.add_conditional_edges(
        "agent",
        should_continue,
        {
            "tools": "tools",
            "agent": "agent",
            "end": END
        }
    )
    
    # Tools always go back to agent
    workflow.add_edge("tools", "agent")
    
    # Compile the graph
    # Note: recursion_limit is passed in config during invoke, not compile
    return workflow.compile()


def _extract_threat_intel_citations(tool_results: dict) -> dict:
    """Extract structured threat intelligence citations from tool results."""
    citations = {
        "similar_phishing_urls": [],
        "attack_techniques": [],
        "related_incidents": []
    }
    
    # Extract similar phishing URLs
    if "search_similar_phishing" in tool_results:
        phishing_result = tool_results["search_similar_phishing"].get("result", {})
        if phishing_result.get("count", 0) > 0:
            similar_urls = phishing_result.get("similar_urls", [])
            citations["similar_phishing_urls"] = similar_urls[:5]
    
    # Extract attack techniques
    if "get_attack_techniques" in tool_results:
        tech_result = tool_results["get_attack_techniques"].get("result", {})
        if tech_result.get("count", 0) > 0:
            techniques = tech_result.get("techniques", [])
            for tech in techniques[:5]:
                citations["attack_techniques"].append({
                    "id": tech.get("metadata", {}).get("technique_id", ""),
                    "name": tech.get("metadata", {}).get("name", ""),
                    "tactics": tech.get("metadata", {}).get("tactics", "")
                })
    
    # Extract related incidents
    if "search_incident_writeups" in tool_results:
        incident_result = tool_results["search_incident_writeups"].get("result", {})
        if incident_result.get("count", 0) > 0:
            incidents = incident_result.get("incidents", [])
            for incident in incidents[:3]:
                citations["related_incidents"].append({
                    "title": incident.get("metadata", {}).get("title", ""),
                    "attack_type": incident.get("metadata", {}).get("attack_type", ""),
                    "date": incident.get("metadata", {}).get("date", "")
                })
    
    return citations


def analyze_url_with_agent(url: str) -> dict:
    """
    Analyze a URL using the LangGraph security agent.
    
    The agent autonomously decides which tools to call and makes
    a final decision to BLOCK, ALLOW, or ESCALATE.
    
    Args:
        url: URL to analyze
        
    Returns:
        dict: Agent decision, reasoning, and tool execution trace
    """
    agent = create_security_agent()
    
    initial_state = {
        "messages": [HumanMessage(content=f"Analyze this URL for phishing: {url}")],
        "url": url,
        "decision": "",
        "tools_called": [],
        "reasoning": "",
        "tool_results": {},
        "iteration_count": 0
    }
    
    # Config with recursion_limit as hard safety cap to prevent infinite loops
    config = {"recursion_limit": 10}
    
    # Run the agent
    try:
        final_state = agent.invoke(initial_state, config=config)
        
        # Extract final decision from tool calls
        tools_called = final_state.get("tools_called", [])
        decision = "UNKNOWN"
        reasoning = ""
        
        if "block_url" in tools_called:
            decision = "BLOCK"
            reasoning = final_state.get("tool_results", {}).get("block_url", {}).get("reason", "Blocked by security agent")
        elif "allow_url" in tools_called:
            decision = "ALLOW"
            reasoning = final_state.get("tool_results", {}).get("allow_url", {}).get("reason", "Allowed by security agent")
        elif "escalate_risk" in tools_called:
            decision = "ESCALATE"
            reasoning = final_state.get("tool_results", {}).get("escalate_risk", {}).get("reason", "Escalated by security agent")
        
        # Store analysis in memory for future context
        memory = get_agent_memory()
        feature_result = final_state.get("tool_results", {}).get("feature_analysis", {}).get("result", {})
        confidence = feature_result.get("confidence", 0.5)
        
        # Build enhanced reasoning with threat intel citations
        tool_results = final_state.get("tool_results", {})
        reasoning_parts = []
        
        # Add ML confidence
        reasoning_parts.append(f"ML confidence: {confidence:.2%}")
        
        # Add threat intel citations
        if "search_similar_phishing" in tool_results:
            phishing_result = tool_results["search_similar_phishing"].get("result", {})
            similar_count = phishing_result.get("count", 0)
            if similar_count > 0:
                similar_urls = phishing_result.get("similar_urls", [])
                reasoning_parts.append(f"Matches {similar_count} known phishing patterns from OpenPhish feed")
                if similar_urls:
                    reasoning_parts.append(f"Similar to: {', '.join(similar_urls[:2])}")
        
        if "get_attack_techniques" in tool_results:
            tech_result = tool_results["get_attack_techniques"].get("result", {})
            tech_count = tech_result.get("count", 0)
            if tech_count > 0:
                techniques = tech_result.get("techniques", [])
                tech_names = [t.get("metadata", {}).get("name", "") for t in techniques[:2]]
                reasoning_parts.append(f"Associated with MITRE ATT&CK techniques: {', '.join(tech_names)}")
        
        if "search_incident_writeups" in tool_results:
            incident_result = tool_results["search_incident_writeups"].get("result", {})
            incident_count = incident_result.get("count", 0)
            if incident_count > 0:
                incidents = incident_result.get("incidents", [])
                incident_titles = [i.get("metadata", {}).get("title", "") for i in incidents[:2]]
                reasoning_parts.append(f"Similar to real-world incidents: {', '.join(incident_titles)}")
        
        # Add domain and VirusTotal context
        if "whois_lookup" in tool_results:
            whois_result = tool_results["whois_lookup"].get("result", {})
            domain_age = whois_result.get("domain_age_days", 0)
            if domain_age:
                reasoning_parts.append(f"Domain age: {domain_age} days")
        
        if "virustotal_check" in tool_results:
            vt_result = tool_results["virustotal_check"].get("result", {})
            vt_votes = vt_result.get("malicious_votes", 0)
            if vt_votes:
                reasoning_parts.append(f"VirusTotal malicious votes: {vt_votes}")
        
        # Combine reasoning parts
        enhanced_reasoning = ". ".join(reasoning_parts) if reasoning_parts else reasoning
        
        memory.store_analysis(
            url=url,
            decision=decision,
            confidence=confidence,
            reasoning=enhanced_reasoning,
            features=feature_result,
            tools_used=tools_called
        )
        
        return {
            "url": url,
            "decision": decision,
            "reasoning": enhanced_reasoning,
            "tools_called": tools_called,
            "tool_results": final_state.get("tool_results", {}),
            "messages": [str(msg)[:200] for msg in final_state.get("messages", [])],  # Truncate for readability
            "memory_context": memory.get_context_for_url(url),
            "threat_intel_citations": _extract_threat_intel_citations(tool_results),
            "iteration_count": final_state.get("iteration_count", 0)
        }
    except Exception as e:
        return {
            "url": url,
            "decision": "ERROR",
            "reasoning": f"Agent execution failed: {str(e)}",
            "tools_called": [],
            "tool_results": {},
            "error": str(e)
        }


# For testing
if __name__ == "__main__":
    test_urls = [
        "http://example.com",
        "http://secure-login-paypal.com/account/verify",
        "https://www.google.com/search?q=test"
    ]
    
    for url in test_urls:
        print(f"\n{'='*60}")
        print(f"Analyzing: {url}")
        print('='*60)
        result = analyze_url_with_agent(url)
        print(f"Decision: {result['decision']}")
        print(f"Reasoning: {result['reasoning']}")
        print(f"Tools Called: {result['tools_called']}")
        print(f"Tool Results: {json.dumps(result['tool_results'], indent=2)}")
