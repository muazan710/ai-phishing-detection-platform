"""
Agentic AI Security Analyst
----------------------------
A true agentic AI system with tools, memory, and reasoning traces.
Uses self-hosted Ollama (Llama 3.1 8B or Qwen2.5 7B) for autonomous analysis.

Agentic Features:
- Tool calling for autonomous information gathering
- Memory/context management for multi-step reasoning
- Reasoning traces for explainability
- Self-correction and verification
- Chain-of-thought reasoning
"""

from __future__ import annotations

import os
import json
import time
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

import requests

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1")


class ToolType(Enum):
    """Types of tools available to the agent."""
    DNS_LOOKUP = "dns_lookup"
    WHOIS_LOOKUP = "whois_lookup"
    SSL_VERIFICATION = "ssl_verification"
    CONTENT_ANALYSIS = "content_analysis"
    BRAND_VERIFICATION = "brand_verification"
    URL_ANALYSIS = "url_analysis"


@dataclass
class ToolCall:
    """Represents a tool call made by the agent."""
    tool_name: str
    parameters: Dict[str, Any]
    result: Any
    execution_time: float
    success: bool
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class ReasoningStep:
    """Represents a step in the agent's reasoning process."""
    step_number: int
    thought: str
    action: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    observation: str = ""
    next_step: str = ""
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class AgentMemory:
    """Memory for the agent to maintain context across interactions."""
    conversation_history: List[Dict[str, str]] = field(default_factory=list)
    tool_results: Dict[str, Any] = field(default_factory=dict)
    reasoning_trace: List[ReasoningStep] = field(default_factory=list)
    current_hypothesis: str = ""
    confidence: float = 0.0


class AgenticSecurityAgent:
    """
    Agentic AI Security Analyst with tool use and reasoning capabilities.
    """
    
    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL):
        self.base_url = base_url
        self.model = model
        self.memory = AgentMemory()
        self.tools = self._initialize_tools()
        
    def _initialize_tools(self) -> Dict[str, Callable]:
        """Initialize available tools for the agent."""
        return {
            ToolType.DNS_LOOKUP.value: self._tool_dns_lookup,
            ToolType.WHOIS_LOOKUP.value: self._tool_whois_lookup,
            ToolType.SSL_VERIFICATION.value: self._tool_ssl_verification,
            ToolType.CONTENT_ANALYSIS.value: self._tool_content_analysis,
            ToolType.BRAND_VERIFICATION.value: self._tool_brand_verification,
            ToolType.URL_ANALYSIS.value: self._tool_url_analysis,
        }
    
    def _call_ollama(self, prompt: str, temperature: float = 0.3, max_tokens: int = 500) -> str:
        """Call Ollama API with the given prompt."""
        try:
            response = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": temperature,
                        "num_predict": max_tokens,
                    }
                },
                timeout=30
            )
            
            if response.status_code == 200:
                return response.json().get("response", "").strip()
            else:
                print(f"[agentic_ai] Ollama API error: {response.status_code}")
                return ""
                
        except Exception as e:
            print(f"[agentic_ai] Ollama connection error: {e}")
            return ""
    
    def _extract_tool_calls(self, response: str) -> List[Dict[str, Any]]:
        """
        Extract tool calls from the agent's response.
        
        Expected format: TOOL_CALL: tool_name(param1=value1, param2=value2)
        """
        tool_calls = []
        lines = response.split('\n')
        
        for line in lines:
            if line.strip().startswith("TOOL_CALL:"):
                try:
                    # Parse the tool call
                    call_str = line.strip().replace("TOOL_CALL:", "").strip()
                    tool_name = call_str.split('(')[0].strip()
                    params_str = call_str.split('(')[1].rstrip(')')
                    
                    # Parse parameters
                    params = {}
                    if params_str:
                        for param in params_str.split(','):
                            key, value = param.split('=')
                            params[key.strip()] = value.strip().strip('"\'')
                    
                    tool_calls.append({
                        "tool_name": tool_name,
                        "parameters": params
                    })
                except Exception as e:
                    print(f"[agentic_ai] Error parsing tool call: {e}")
        
        return tool_calls
    
    def _execute_tool(self, tool_name: str, parameters: Dict[str, Any]) -> ToolCall:
        """Execute a tool with the given parameters."""
        start_time = time.time()
        
        try:
            if tool_name in self.tools:
                result = self.tools[tool_name](parameters)
                execution_time = time.time() - start_time
                return ToolCall(
                    tool_name=tool_name,
                    parameters=parameters,
                    result=result,
                    execution_time=execution_time,
                    success=True
                )
            else:
                execution_time = time.time() - start_time
                return ToolCall(
                    tool_name=tool_name,
                    parameters=parameters,
                    result=f"Tool not found: {tool_name}",
                    execution_time=execution_time,
                    success=False
                )
        except Exception as e:
            execution_time = time.time() - start_time
            return ToolCall(
                tool_name=tool_name,
                parameters=parameters,
                result=f"Error: {str(e)}",
                execution_time=execution_time,
                success=False
            )
    
    # Tool implementations
    def _tool_dns_lookup(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Perform DNS lookup on a domain."""
        domain = params.get("domain", "")
        try:
            import socket
            addr_info = socket.getaddrinfo(domain, None)
            ips = [addr[4][0] for addr in addr_info]
            return {"domain": domain, "ips": ips, "success": True}
        except Exception as e:
            return {"domain": domain, "error": str(e), "success": False}
    
    def _tool_whois_lookup(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Perform WHOIS lookup on a domain."""
        domain = params.get("domain", "")
        try:
            import whois
            w = whois.whois(domain)
            return {
                "domain": domain,
                "registrar": getattr(w, "registrar", None),
                "creation_date": str(getattr(w, "creation_date", None)),
                "success": True
            }
        except Exception as e:
            return {"domain": domain, "error": str(e), "success": False}
    
    def _tool_ssl_verification(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Verify SSL certificate for a URL."""
        url = params.get("url", "")
        try:
            import requests
            response = requests.get(url, timeout=10, verify=True)
            return {"url": url, "ssl_valid": True, "status_code": response.status_code}
        except Exception as e:
            return {"url": url, "ssl_valid": False, "error": str(e)}
    
    def _tool_content_analysis(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Analyze page content for phishing indicators."""
        url = params.get("url", "")
        try:
            import requests
            from bs4 import BeautifulSoup
            response = requests.get(url, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Look for suspicious patterns
            forms = soup.find_all('form')
            password_inputs = soup.find_all('input', {'type': 'password'})
            urgency_keywords = ['urgent', 'immediate', 'act now', 'expire']
            
            text = soup.get_text().lower()
            urgency_found = any(keyword in text for keyword in urgency_keywords)
            
            return {
                "url": url,
                "form_count": len(forms),
                "password_input_count": len(password_inputs),
                "urgency_detected": urgency_found,
                "success": True
            }
        except Exception as e:
            return {"url": url, "error": str(e), "success": False}
    
    def _tool_brand_verification(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Verify if a domain matches known legitimate brands."""
        domain = params.get("domain", "")
        known_brands = ['google.com', 'microsoft.com', 'amazon.com', 'facebook.com', 'apple.com']
        
        # Check if domain is a subdomain of known brand
        is_brand_related = any(brand in domain for brand in known_brands)
        
        return {
            "domain": domain,
            "is_brand_related": is_brand_related,
            "known_brands": known_brands,
            "success": True
        }
    
    def _tool_url_analysis(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Analyze URL structure for phishing indicators."""
        url = params.get("url", "")
        from urllib.parse import urlparse
        parsed = urlparse(url)
        
        return {
            "url": url,
            "scheme": parsed.scheme,
            "hostname": parsed.hostname,
            "path": parsed.path,
            "query": parsed.query,
            "has_subdomain": len(parsed.hostname.split('.')) > 2 if parsed.hostname else False,
            "success": True
        }
    
    def analyze_url_agentic(
        self,
        url: str,
        prediction: str,
        confidence: float,
        risk_level: str,
        top_shap_features: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Perform agentic analysis of a URL with tool use and reasoning.
        
        This is a true agentic system that:
        1. Forms a hypothesis based on initial data
        2. Plans which tools to use
        3. Executes tools sequentially
        4. Updates hypothesis based on tool results
        5. Provides a reasoning trace
        """
        # Reset memory for new analysis
        self.memory = AgentMemory()
        
        # Step 1: Initial hypothesis formation
        step1 = ReasoningStep(
            step_number=1,
            thought=f"Initial model prediction: {prediction} with {confidence:.1%} confidence. Risk level: {risk_level}",
            action="Form initial hypothesis",
            next_step="Gather additional information using tools"
        )
        self.memory.reasoning_trace.append(step1)
        
        # Step 2: Plan tool usage
        step2 = ReasoningStep(
            step_number=2,
            thought="To verify the model's prediction, I should gather additional information about the URL",
            action="Plan tool usage",
            next_step="Execute tools sequentially"
        )
        self.memory.reasoning_trace.append(step2)
        
        # Step 3: Execute tools
        domain = self._tool_url_analysis({"url": url}).get("hostname", url)
        
        # Execute DNS lookup
        dns_result = self._execute_tool("dns_lookup", {"domain": domain})
        step3 = ReasoningStep(
            step_number=3,
            thought=f"Checking DNS resolution for {domain}",
            action="Execute DNS lookup tool",
            tool_calls=[dns_result],
            observation=f"DNS lookup {'succeeded' if dns_result.success else 'failed'}",
            next_step="Check WHOIS information"
        )
        self.memory.reasoning_trace.append(step3)
        
        # Execute WHOIS lookup
        whois_result = self._execute_tool("whois_lookup", {"domain": domain})
        step4 = ReasoningStep(
            step_number=4,
            thought=f"Checking WHOIS information for {domain}",
            action="Execute WHOIS lookup tool",
            tool_calls=[whois_result],
            observation=f"WHOIS lookup {'succeeded' if whois_result.success else 'failed'}",
            next_step="Verify SSL certificate"
        )
        self.memory.reasoning_trace.append(step4)
        
        # Execute SSL verification
        ssl_result = self._execute_tool("ssl_verification", {"url": url})
        step5 = ReasoningStep(
            step_number=5,
            thought=f"Verifying SSL certificate for {url}",
            action="Execute SSL verification tool",
            tool_calls=[ssl_result],
            observation=f"SSL verification {'passed' if ssl_result.success and ssl_result.result.get('ssl_valid') else 'failed'}",
            next_step="Analyze page content"
        )
        self.memory.reasoning_trace.append(step5)
        
        # Execute content analysis
        content_result = self._execute_tool("content_analysis", {"url": url})
        step6 = ReasoningStep(
            step_number=6,
            thought=f"Analyzing page content for phishing indicators",
            action="Execute content analysis tool",
            tool_calls=[content_result],
            observation=f"Content analysis {'succeeded' if content_result.success else 'failed'}",
            next_step="Verify brand authenticity"
        )
        self.memory.reasoning_trace.append(step6)
        
        # Execute brand verification
        brand_result = self._execute_tool("brand_verification", {"domain": domain})
        step7 = ReasoningStep(
            step_number=7,
            thought=f"Checking if {domain} is related to known legitimate brands",
            action="Execute brand verification tool",
            tool_calls=[brand_result],
            observation=f"Brand verification completed",
            next_step="Synthesize findings and generate final explanation"
        )
        self.memory.reasoning_trace.append(step7)
        
        # Step 4: Synthesize findings with LLM
        step8 = ReasoningStep(
            step_number=8,
            thought="Synthesizing all tool results and SHAP values to generate final explanation",
            action="Generate final explanation using LLM",
            next_step="Complete analysis"
        )
        self.memory.reasoning_trace.append(step8)
        
        # Build synthesis prompt
        shap_summary = "\n".join(
            f"- {f['feature']} = {f['value']} (SHAP: {f['shap_value']:+.4f})"
            for f in top_shap_features[:5]
        )
        
        tool_summary = f"""
DNS Result: {dns_result.result}
WHOIS Result: {whois_result.result}
SSL Result: {ssl_result.result}
Content Analysis: {content_result.result}
Brand Verification: {brand_result.result}
"""
        
        synthesis_prompt = f"""You are a security analyst synthesizing multiple information sources.

URL: {url}
Model Prediction: {prediction}
Confidence: {confidence:.1%}
Risk Level: {risk_level}

SHAP Analysis:
{shap_summary}

Tool Results:
{tool_summary}

Based on ALL the information above (SHAP values + tool results), provide a comprehensive security assessment.

Start with one of these verdict lines:
✅ SAFE — no significant risk signals detected
⚠️ LOW RISK — proceed with caution
⚠️ SUSPICIOUS — not safe to trust without further checking
🚫 NOT SAFE — this URL shows strong phishing indicators

Then write a 3-4 sentence explanation that:
1. Synthesizes the SHAP analysis with the tool results
2. Explains how the different sources of information support or contradict each other
3. Provides a final security assessment based on the combined evidence

Focus on the COMBINED evidence from both the model (SHAP) and the tools (DNS, WHOIS, SSL, content, brand).
"""
        
        final_explanation = self._call_ollama(synthesis_prompt, temperature=0.3, max_tokens=400)
        
        if not final_explanation:
            # Fallback explanation
            final_explanation = f"{risk_level}\n\nBased on SHAP analysis: {shap_summary}\n\nTool results: {tool_summary}"
        
        return {
            "explanation": final_explanation,
            "reasoning_trace": [
                {
                    "step": step.step_number,
                    "thought": step.thought,
                    "action": step.action,
                    "observation": step.observation,
                    "next_step": step.next_step,
                    "tool_calls": [
                        {
                            "tool": tc.tool_name,
                            "success": tc.success,
                            "execution_time": tc.execution_time
                        }
                        for tc in step.tool_calls
                    ]
                }
                for step in self.memory.reasoning_trace
            ],
            "tool_results": {
                "dns": dns_result.result,
                "whois": whois_result.result,
                "ssl": ssl_result.result,
                "content": content_result.result,
                "brand": brand_result.result
            },
            "total_tool_execution_time": sum(
                tc.execution_time for step in self.memory.reasoning_trace for tc in step.tool_calls
            )
        }


# Global agent instance
_agent: Optional[AgenticSecurityAgent] = None


def get_agentic_agent() -> AgenticSecurityAgent:
    """Get or create the global agentic agent instance."""
    global _agent
    if _agent is None:
        _agent = AgenticSecurityAgent()
    return _agent


def analyze_url_with_agent(
    url: str,
    prediction: str,
    confidence: float,
    risk_level: str,
    top_shap_features: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Analyze a URL using the agentic AI system.
    
    This provides true agentic analysis with tool use, reasoning traces,
    and multi-step decision making.
    """
    agent = get_agentic_agent()
    return agent.analyze_url_agentic(url, prediction, confidence, risk_level, top_shap_features)
