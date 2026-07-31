"""
RAG System for Threat Intelligence
----------------------------------
Retrieval-Augmented Generation using ChromaDB to ground explanations
in real threat intelligence sources.
"""

import os
from typing import List, Dict, Optional
from chromadb import Client, Collection
from chromadb.config import Settings
import json


class ThreatIntelRAG:
    """RAG system for threat intelligence grounding."""
    
    def __init__(self, persist_directory: str = None):
        """Initialize ChromaDB for threat intelligence storage."""
        if persist_directory:
            self.client = Client(Settings(persist_directory=persist_directory))
        else:
            self.client = Client()
        
        self.collection_name = "threat_intel"
        self.collection = self._get_or_create_collection()
    
    def _get_or_create_collection(self) -> Collection:
        """Get or create the threat intelligence collection."""
        try:
            return self.client.get_collection(self.collection_name)
        except:
            return self.client.create_collection(
                name=self.collection_name,
                metadata={"description": "Threat intelligence for phishing detection"}
            )
    
    def add_threat_intel(self, documents: List[str], metadatas: List[Dict], ids: List[str]):
        """
        Add threat intelligence documents to the collection.
        
        Args:
            documents: List of threat intelligence text
            metadatas: List of metadata dicts (attack_type, source, date, etc.)
            ids: List of unique IDs for each document
        """
        self.collection.add(
            documents=documents,
            metadatas=metadatas,
            ids=ids
        )
    
    def query_threat_intel(self, query: str, n_results: int = 3) -> List[Dict]:
        """
        Query threat intelligence for relevant information.
        
        Args:
            query: Query string (e.g., URL pattern, domain)
            n_results: Number of results to return
            
        Returns:
            List of relevant threat intelligence documents
        """
        results = self.collection.query(
            query_texts=[query],
            n_results=n_results
        )
        
        formatted_results = []
        for i in range(len(results["documents"][0])):
            formatted_results.append({
                "document": results["documents"][0][i],
                "metadata": results["metadatas"][0][i],
                "distance": results["distances"][0][i]
            })
        
        return formatted_results
    
    def get_similar_patterns(self, url: str, n_results: int = 5) -> List[Dict]:
        """
        Get similar phishing patterns from threat intelligence.
        
        Args:
            url: URL to find similar patterns for
            n_results: Number of results to return
            
        Returns:
            List of similar patterns with explanations
        """
        return self.query_threat_intel(url, n_results)


def load_sample_threat_intel(rag: ThreatIntelRAG):
    """
    Load sample threat intelligence into the RAG system.
    In production, this would pull from OpenPhish, PhishTank, MITRE ATT&CK.
    """
    sample_intel = [
        {
            "document": "Brand impersonation attacks often use domain names similar to legitimate brands with slight modifications like adding words like 'secure', 'login', 'verify', or 'account' to the domain name. Common targets include PayPal, Apple, Microsoft, Netflix, and banking institutions.",
            "metadata": {
                "attack_type": "brand_impersonation",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "high"
            },
            "id": "intel_001"
        },
        {
            "document": "URL shorteners (bit.ly, tinyurl.com, goo.gl) are frequently used in phishing campaigns to hide malicious destinations. Attackers use them to bypass URL filters and make links appear legitimate in emails and social media.",
            "metadata": {
                "attack_type": "url_shortener",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "medium"
            },
            "id": "intel_002"
        },
        {
            "document": "Credential harvesting attacks typically target login pages with forms that capture usernames, passwords, and sometimes 2FA codes. These pages often have high visual similarity to legitimate sites but are hosted on different domains.",
            "metadata": {
                "attack_type": "credential_harvesting",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "high"
            },
            "id": "intel_003"
        },
        {
            "document": "Homoglyph attacks use visually similar characters from different Unicode scripts (e.g., Cyrillic 'а' instead of Latin 'a') to create domain names that appear identical to legitimate domains. These are difficult to detect without Unicode normalization.",
            "metadata": {
                "attack_type": "homoglyph",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "high"
            },
            "id": "intel_004"
        },
        {
            "document": "Subdomain abuse involves creating subdomains on compromised legitimate domains to host phishing content. Since the parent domain is legitimate, these subdomains may pass security checks until the compromise is detected.",
            "metadata": {
                "attack_type": "subdomain_abuse",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "medium"
            },
            "id": "intel_005"
        },
        {
            "document": "Character substitution attacks replace letters with similar-looking numbers or symbols (e.g., 'paypa1.com', 'g00gle.com') to evade detection while maintaining visual similarity to legitimate domains.",
            "metadata": {
                "attack_type": "character_substitution",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "medium"
            },
            "id": "intel_006"
        },
        {
            "document": "Newly registered domains (less than 30 days old) are significantly more likely to be used for phishing. Attackers register domains in bulk and abandon them after blacklisting. Domain age is a strong phishing indicator.",
            "metadata": {
                "attack_type": "new_domain",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "medium"
            },
            "id": "intel_007"
        },
        {
            "document": "Phishing campaigns targeting financial institutions often use urgency indicators in URLs and page content (e.g., 'verify', 'urgent', 'immediate', 'suspended') to pressure victims into acting quickly without verification.",
            "metadata": {
                "attack_type": "financial_phishing",
                "source": "internal_analysis",
                "date": "2024-07-01",
                "severity": "high"
            },
            "id": "intel_008"
        }
    ]
    
    documents = [item["document"] for item in sample_intel]
    metadatas = [item["metadata"] for item in sample_intel]
    ids = [item["id"] for item in sample_intel]
    
    rag.add_threat_intel(documents, metadatas, ids)
    print(f"Loaded {len(sample_intel)} threat intelligence documents")


def generate_rag_explanation(url: str, rag: ThreatIntelRAG, shap_features: List[Dict]) -> str:
    """
    Generate a RAG-grounded explanation for a URL prediction.
    
    Args:
        url: URL being analyzed
        rag: RAG system instance
        shap_features: SHAP feature explanations
        
    Returns:
        RAG-grounded explanation with citations
    """
    # Query threat intelligence
    similar_patterns = rag.get_similar_patterns(url, n_results=3)
    
    # Build explanation
    explanation_parts = [f"Analysis for {url}:\n"]
    
    # Add SHAP-based reasoning
    if shap_features:
        explanation_parts.append("\nModel Reasoning (SHAP):")
        for feat in shap_features[:3]:
            direction = "increases" if feat["shap_value"] > 0 else "decreases"
            explanation_parts.append(f"- {feat['feature']} ({direction} phishing risk)")
    
    # Add threat intelligence citations
    if similar_patterns:
        explanation_parts.append("\nThreat Intelligence Context:")
        for i, pattern in enumerate(similar_patterns, 1):
            explanation_parts.append(f"\n{i}. {pattern['document']}")
            explanation_parts.append(f"   Source: {pattern['metadata']['source']}, Severity: {pattern['metadata']['severity']}")
    else:
        explanation_parts.append("\nNo similar threat patterns found in database.")
    
    return "\n".join(explanation_parts)


# For testing
if __name__ == "__main__":
    # Initialize RAG system
    rag = ThreatIntelRAG(persist_directory="../data/threat_intel_db")
    
    # Load sample threat intelligence
    load_sample_threat_intel(rag)
    
    # Test query
    test_url = "http://secure-login-paypal.com/account/verify"
    print(f"\nQuerying for: {test_url}")
    results = rag.get_similar_patterns(test_url)
    
    print("\nSimilar Patterns:")
    for i, result in enumerate(results, 1):
        print(f"\n{i}. {result['document']}")
        print(f"   Attack Type: {result['metadata']['attack_type']}")
        print(f"   Severity: {result['metadata']['severity']}")
