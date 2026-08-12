"""
Agent Memory System
-------------------
Memory/context layer for the security agent to reference similar URLs seen before.
This provides context-aware decision making and enables the agent to learn from past analyses.

Future Enhancement: Vector DB integration for semantic similarity search.
"""

from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from collections import defaultdict
import hashlib


@dataclass
class URLAnalysis:
    """Represents a past URL analysis for memory."""
    url: str
    url_hash: str
    decision: str  # BLOCK, ALLOW, ESCALATE
    confidence: float
    reasoning: str
    features: Dict[str, Any]
    timestamp: datetime
    tools_used: List[str]
    similar_urls: List[str] = field(default_factory=list)


class AgentMemory:
    """
    Memory system for the security agent.
    
    Stores past URL analyses and provides similarity-based context.
    Currently uses in-memory storage with plans for vector DB integration.
    """
    
    def __init__(self, max_memory_size: int = 1000, similarity_threshold: float = 0.7):
        self.max_memory_size = max_memory_size
        self.similarity_threshold = similarity_threshold
        
        # In-memory storage (future: replace with vector DB)
        self.memory: Dict[str, URLAnalysis] = {}  # url_hash -> URLAnalysis
        self.domain_memory: Dict[str, List[str]] = defaultdict(list)  # domain -> list of url_hashes
        self.decision_history: List[str] = []  # Track recent decisions for patterns
        
    def _hash_url(self, url: str) -> str:
        """Create a hash of the URL for memory key."""
        return hashlib.sha256(url.encode()).hexdigest()[:16]
    
    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL."""
        from urllib.parse import urlparse
        parsed = urlparse(url if "://" in url else f"http://{url}")
        return parsed.hostname or ""
    
    def _calculate_similarity(self, url1: str, url2: str) -> float:
        """
        Calculate similarity between two URLs.
        
        Currently uses simple string similarity and domain matching.
        Future: Use vector embeddings for semantic similarity.
        """
        # Domain match
        domain1 = self._extract_domain(url1)
        domain2 = self._extract_domain(url2)
        
        if domain1 == domain2:
            return 0.9  # High similarity for same domain
        
        # Path similarity (simplified)
        path1 = url1.split('/')[-1] if '/' in url1 else ""
        path2 = url2.split('/')[-1] if '/' in url2 else ""
        
        if path1 == path2 and path1:
            return 0.7  # Medium similarity for same path
        
        # String similarity (Levenshtein-like)
        if url1 == url2:
            return 1.0
        
        # Simple overlap check
        set1 = set(url1.lower().replace('.', '').replace('/', '').replace('-', ''))
        set2 = set(url2.lower().replace('.', '').replace('/', '').replace('-', ''))
        
        if not set1 or not set2:
            return 0.0
        
        intersection = len(set1 & set2)
        union = len(set1 | set2)
        
        return intersection / union if union > 0 else 0.0
    
    def store_analysis(
        self,
        url: str,
        decision: str,
        confidence: float,
        reasoning: str,
        features: Dict[str, Any],
        tools_used: List[str]
    ) -> None:
        """Store a URL analysis in memory."""
        url_hash = self._hash_url(url)
        domain = self._extract_domain(url)
        
        analysis = URLAnalysis(
            url=url,
            url_hash=url_hash,
            decision=decision,
            confidence=confidence,
            reasoning=reasoning,
            features=features,
            timestamp=datetime.now(),
            tools_used=tools_used
        )
        
        # Store in memory
        self.memory[url_hash] = analysis
        self.domain_memory[domain].append(url_hash)
        self.decision_history.append(decision)
        
        # Keep memory size bounded
        if len(self.memory) > self.max_memory_size:
            self._evict_oldest()
    
    def _evict_oldest(self) -> None:
        """Evict oldest analysis when memory is full."""
        if not self.memory:
            return
        
        # Find oldest analysis
        oldest_hash = min(
            self.memory.keys(),
            key=lambda h: self.memory[h].timestamp
        )
        
        # Remove from memory
        analysis = self.memory[oldest_hash]
        domain = self._extract_domain(analysis.url)
        
        del self.memory[oldest_hash]
        if domain in self.domain_memory:
            self.domain_memory[domain].remove(oldest_hash)
    
    def get_similar_analyses(
        self,
        url: str,
        limit: int = 5
    ) -> List[URLAnalysis]:
        """
        Find similar URLs from memory.
        
        Returns analyses of URLs similar to the given URL.
        """
        domain = self._extract_domain(url)
        
        # First, check same domain
        similar = []
        
        if domain in self.domain_memory:
            for url_hash in self.domain_memory[domain]:
                if url_hash in self.memory:
                    analysis = self.memory[url_hash]
                    similarity = self._calculate_similarity(url, analysis.url)
                    if similarity >= self.similarity_threshold:
                        similar.append((similarity, analysis))
        
        # Sort by similarity
        similar.sort(key=lambda x: x[0], reverse=True)
        
        # Return top N
        return [analysis for _, analysis in similar[:limit]]
    
    def get_domain_history(self, domain: str, limit: int = 10) -> List[URLAnalysis]:
        """Get analysis history for a specific domain."""
        if domain not in self.domain_memory:
            return []
        
        analyses = []
        for url_hash in self.domain_memory[domain][-limit:]:
            if url_hash in self.memory:
                analyses.append(self.memory[url_hash])
        
        return sorted(analyses, key=lambda a: a.timestamp, reverse=True)
    
    def get_decision_pattern(self, recent_n: int = 50) -> Dict[str, int]:
        """Get pattern of recent decisions."""
        recent_decisions = self.decision_history[-recent_n:]
        pattern = {"BLOCK": 0, "ALLOW": 0, "ESCALATE": 0, "ERROR": 0}
        
        for decision in recent_decisions:
            if decision in pattern:
                pattern[decision] += 1
            else:
                pattern["ERROR"] += 1
        
        return pattern
    
    def get_context_for_url(self, url: str) -> Dict[str, Any]:
        """
        Get context information for a URL from memory.
        
        This provides the agent with:
        - Similar URLs seen before
        - Domain history
        - Decision patterns
        """
        similar_analyses = self.get_similar_analyses(url)
        domain = self._extract_domain(url)
        domain_history = self.get_domain_history(domain)
        decision_pattern = self.get_decision_pattern()
        
        return {
            "similar_urls": [
                {
                    "url": analysis.url,
                    "decision": analysis.decision,
                    "confidence": analysis.confidence,
                    "reasoning": analysis.reasoning,
                    "timestamp": analysis.timestamp.isoformat()
                }
                for analysis in similar_analyses
            ],
            "domain_history": [
                {
                    "url": analysis.url,
                    "decision": analysis.decision,
                    "confidence": analysis.confidence,
                    "timestamp": analysis.timestamp.isoformat()
                }
                for analysis in domain_history
            ],
            "decision_pattern": decision_pattern,
            "total_analyses": len(self.memory),
            "domain_analyses": len(self.domain_memory.get(domain, []))
        }


# Global memory instance
_memory: Optional[AgentMemory] = None


def get_agent_memory() -> AgentMemory:
    """Get or create the global agent memory instance."""
    global _memory
    if _memory is None:
        _memory = AgentMemory()
    return _memory


def reset_agent_memory() -> None:
    """Reset the global agent memory (useful for testing)."""
    global _memory
    _memory = None
