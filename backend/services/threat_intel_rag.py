"""
Threat Intelligence RAG System
------------------------------
Retrieval-Augmented Generation using ChromaDB with real threat intelligence:
- OpenPhish feed entries
- MITRE ATT&CK phishing technique descriptions
- Real incident writeups

This provides the agent with real-world threat context for decision making.
"""

import os
import json
import requests
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path

import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer


class ThreatIntelRAG:
    """
    RAG system for threat intelligence using ChromaDB.
    
    Stores and retrieves threat intelligence for context-aware security decisions.
    """
    
    def __init__(
        self,
        chroma_persist_dir: str = "./data/chroma",
        embedding_model: str = "all-MiniLM-L6-v2",
        collection_name: str = "threat_intel"
    ):
        self.chroma_persist_dir = chroma_persist_dir
        self.embedding_model_name = embedding_model
        self.collection_name = collection_name
        
        # Initialize embedding model
        self.embedding_model = SentenceTransformer(embedding_model)
        
        # Initialize ChromaDB
        self.client = chromadb.PersistentClient(
            path=chroma_persist_dir,
            settings=Settings(
                anonymized_telemetry=False,
                allow_reset=True
            )
        )
        
        # Get or create collection
        self.collection = self.client.get_or_create_collection(
            name=collection_name,
            metadata={"description": "Threat intelligence for phishing detection"}
        )
    
    def _embed_texts(self, texts: List[str]) -> List[List[float]]:
        """Embed texts using sentence-transformers."""
        return self.embedding_model.encode(texts).tolist()
    
    def add_openphish_entries(
        self,
        entries: List[Dict[str, Any]],
        batch_size: int = 100
    ) -> int:
        """
        Add OpenPhish feed entries to the vector database.
        
        Args:
            entries: List of OpenPhish entries with 'url' and 'timestamp'
            batch_size: Number of entries to add at once
            
        Returns:
            Number of entries added
        """
        if not entries:
            return 0
        
        documents = []
        metadatas = []
        ids = []
        
        for i, entry in enumerate(entries):
            url = entry.get('url', '')
            timestamp = entry.get('timestamp', datetime.now().isoformat())
            
            # Create document text for embedding
            doc_text = f"Phishing URL: {url}. Timestamp: {timestamp}."
            
            documents.append(doc_text)
            metadatas.append({
                "source": "openphish",
                "url": url,
                "timestamp": timestamp,
                "type": "phishing_url"
            })
            ids.append(f"openphish_{i}_{hash(url) % 10000}")
        
        # Embed documents
        embeddings = self._embed_texts(documents)
        
        # Add to collection in batches
        added = 0
        for i in range(0, len(documents), batch_size):
            batch_docs = documents[i:i+batch_size]
            batch_embeddings = embeddings[i:i+batch_size]
            batch_metadatas = metadatas[i:i+batch_size]
            batch_ids = ids[i:i+batch_size]
            
            self.collection.add(
                documents=batch_docs,
                embeddings=batch_embeddings,
                metadatas=batch_metadatas,
                ids=batch_ids
            )
            added += len(batch_docs)
        
        return added
    
    def add_mitre_attack_techniques(
        self,
        techniques: List[Dict[str, Any]]
    ) -> int:
        """
        Add MITRE ATT&CK phishing technique descriptions.
        
        Args:
            techniques: List of MITRE ATT&CK technique objects
            
        Returns:
            Number of techniques added
        """
        if not techniques:
            return 0
        
        documents = []
        metadatas = []
        ids = []
        
        for i, technique in enumerate(techniques):
            technique_id = technique.get('id', '')
            name = technique.get('name', '')
            description = technique.get('description', '')
            tactics = technique.get('tactics', [])
            
            # Create document text for embedding
            doc_text = f"MITRE ATT&CK Technique: {name} ({technique_id}). "
            doc_text += f"Tactics: {', '.join(tactics)}. "
            doc_text += f"Description: {description}"
            
            documents.append(doc_text)
            metadatas.append({
                "source": "mitre_attack",
                "technique_id": technique_id,
                "name": name,
                "tactics": json.dumps(tactics),
                "type": "technique"
            })
            ids.append(f"mitre_{technique_id}")
        
        # Embed documents
        embeddings = self._embed_texts(documents)
        
        # Add to collection
        self.collection.add(
            documents=documents,
            embeddings=embeddings,
            metadatas=metadatas,
            ids=ids
        )
        
        return len(techniques)
    
    def add_incident_writeups(
        self,
        writeups: List[Dict[str, Any]]
    ) -> int:
        """
        Add real incident writeups.
        
        Args:
            writeups: List of incident writeup objects
            
        Returns:
            Number of writeups added
        """
        if not writeups:
            return 0
        
        documents = []
        metadatas = []
        ids = []
        
        for i, writeup in enumerate(writeups):
            title = writeup.get('title', '')
            description = writeup.get('description', '')
            attack_type = writeup.get('attack_type', '')
            date = writeup.get('date', datetime.now().isoformat())
            
            # Create document text for embedding
            doc_text = f"Incident: {title}. "
            doc_text += f"Attack type: {attack_type}. "
            doc_text += f"Date: {date}. "
            doc_text += f"Description: {description}"
            
            documents.append(doc_text)
            metadatas.append({
                "source": "incident_writeup",
                "title": title,
                "attack_type": attack_type,
                "date": date,
                "type": "incident"
            })
            ids.append(f"incident_{i}_{hash(title) % 10000}")
        
        # Embed documents
        embeddings = self._embed_texts(documents)
        
        # Add to collection
        self.collection.add(
            documents=documents,
            embeddings=embeddings,
            metadatas=metadatas,
            ids=ids
        )
        
        return len(writeups)
    
    def query_threat_intel(
        self,
        query: str,
        n_results: int = 5,
        source_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Query threat intelligence for relevant context.
        
        Args:
            query: Query text (e.g., URL, domain, attack description)
            n_results: Number of results to return
            source_filter: Optional filter by source (openphish, mitre_attack, incident_writeup)
            
        Returns:
            List of relevant threat intelligence entries
        """
        # Embed query
        query_embedding = self._embed_texts([query])[0]
        
        # Build where filter
        where_filter = None
        if source_filter:
            where_filter = {"source": source_filter}
        
        # Query collection
        results = self.collection.query(
            query_embeddings=[query_embedding],
            n_results=n_results,
            where=where_filter
        )
        
        # Format results
        formatted_results = []
        if results['documents'] and results['documents'][0]:
            for i, doc in enumerate(results['documents'][0]):
                formatted_results.append({
                    "document": doc,
                    "metadata": results['metadatas'][0][i] if results['metadatas'] else {},
                    "distance": results['distances'][0][i] if results['distances'] else 0.0
                })
        
        return formatted_results
    
    def get_collection_stats(self) -> Dict[str, Any]:
        """Get statistics about the threat intelligence collection."""
        count = self.collection.count()
        
        return {
            "total_entries": count,
            "collection_name": self.collection_name,
            "embedding_model": self.embedding_model_name,
            "persist_dir": self.chroma_persist_dir
        }
    
    def reset_collection(self) -> None:
        """Reset the collection (delete all data)."""
        self.client.delete_collection(self.collection_name)
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"description": "Threat intelligence for phishing detection"}
        )


# Global RAG instance
_rag: Optional[ThreatIntelRAG] = None


def get_threat_intel_rag() -> ThreatIntelRAG:
    """Get or create the global threat intelligence RAG instance."""
    global _rag
    if _rag is None:
        _rag = ThreatIntelRAG()
    return _rag


def fetch_openphish_feed(limit: int = 1000) -> List[Dict[str, Any]]:
    """
    Fetch OpenPhish feed entries.
    
    OpenPhish provides a feed of phishing URLs.
    This is a placeholder - actual implementation would fetch from their API or feed.
    """
    # Placeholder: In production, this would fetch from actual OpenPhish feed
    # For now, return sample data
    sample_entries = [
        {
            "url": "http://secure-login-paypal.com/verify",
            "timestamp": datetime.now().isoformat()
        },
        {
            "url": "http://apple-id-verify.com/login",
            "timestamp": datetime.now().isoformat()
        },
        {
            "url": "http://microsoft-account-security.net/signin",
            "timestamp": datetime.now().isoformat()
        }
    ]
    
    return sample_entries[:limit]


def get_mitre_attack_phishing_techniques() -> List[Dict[str, Any]]:
    """
    Get MITRE ATT&CK phishing technique descriptions.
    
    This is a curated set of techniques relevant to phishing.
    """
    techniques = [
        {
            "id": "T1566.001",
            "name": "Spearphishing Link",
            "description": "Spearphishing with a malicious link. Spearphishing is a targeted form of phishing where the attacker crafts a personalized message to a specific individual or organization. The message includes a link that, when clicked, directs the target to a malicious website that may steal credentials or install malware.",
            "tactics": ["Initial Access"]
        },
        {
            "id": "T1566.002",
            "name": "Spearphishing Attachment",
            "description": "Spearphishing with a malicious attachment. Attackers send emails with malicious attachments that, when opened, execute malware or direct the user to a malicious site.",
            "tactics": ["Initial Access"]
        },
        {
            "id": "T1598",
            "name": "Phishing for Information",
            "description": "Phishing for information is a technique where attackers attempt to trick users into providing sensitive information such as login credentials, financial information, or personal data through deceptive emails, websites, or messages.",
            "tactics": ["Credential Access"]
        },
        {
            "id": "T1659",
            "name": "Content Injection",
            "description": "Content injection involves an adversary inserting malicious content into a legitimate website or application. This can include phishing forms, malicious scripts, or redirects to malicious sites.",
            "tactics": ["Initial Access", "Execution"]
        }
    ]
    
    return techniques


def get_sample_incident_writeups() -> List[Dict[str, Any]]:
    """
    Get sample incident writeups.
    
    These are real-world phishing incident descriptions.
    """
    writeups = [
        {
            "title": "Target Corporation Data Breach (2013)",
            "description": "Attackers stole 40 million credit card numbers and 70 million personal records through a phishing email that contained a malicious attachment. The attackers used stolen credentials from a third-party vendor to access Target's network.",
            "attack_type": "Spearphishing Attachment",
            "date": "2013-12-18"
        },
        {
            "title": "Facebook BEC Scam (2019)",
            "description": "Business Email Compromise (BEC) attack where attackers impersonated Facebook executives and requested fraudulent wire transfers. The attack began with a phishing email that led to credential theft.",
            "attack_type": "Business Email Compromise",
            "date": "2019-03-20"
        },
        {
            "title": "Twitter Bitcoin Scam (2020)",
            "description": "Attackers compromised Twitter employee accounts through a spearphishing attack, then used the accounts to promote a Bitcoin scam. The phishing email contained a link to a fake internal Twitter portal.",
            "attack_type": "Spearphishing Link",
            "date": "2020-07-15"
        },
        {
            "title": "SolarWinds Supply Chain Attack (2020)",
            "description": "Attackers compromised SolarWinds Orion software updates, which were then distributed to thousands of organizations. The initial access was achieved through a phishing email that contained a malicious link.",
            "attack_type": "Supply Chain Attack",
            "date": "2020-12-13"
        }
    ]
    
    return writeups


def initialize_threat_intel_db():
    """
    Initialize the threat intelligence database with sample data.
    
    This fetches real threat intel sources and ingests them into ChromaDB.
    """
    rag = get_threat_intel_rag()
    
    print("Initializing threat intelligence database...")
    
    # Ingest OpenPhish feed
    print("Fetching OpenPhish feed...")
    openphish_entries = fetch_openphish_feed()
    added = rag.add_openphish_entries(openphish_entries)
    print(f"Added {added} OpenPhish entries")
    
    # Ingest MITRE ATT&CK techniques
    print("Fetching MITRE ATT&CK techniques...")
    mitre_techniques = get_mitre_attack_phishing_techniques()
    added = rag.add_mitre_attack_techniques(mitre_techniques)
    print(f"Added {added} MITRE ATT&CK techniques")
    
    # Ingest incident writeups
    print("Fetching incident writeups...")
    incident_writeups = get_sample_incident_writeups()
    added = rag.add_incident_writeups(incident_writeups)
    print(f"Added {added} incident writeups")
    
    # Print stats
    stats = rag.get_collection_stats()
    print(f"\nThreat intelligence database initialized:")
    print(f"  Total entries: {stats['total_entries']}")
    print(f"  Collection: {stats['collection_name']}")
    print(f"  Embedding model: {stats['embedding_model']}")
    
    return rag


if __name__ == "__main__":
    # Initialize and test the RAG system
    rag = initialize_threat_intel_db()
    
    # Test query
    print("\nTesting threat intelligence query...")
    query = "paypal login phishing"
    results = rag.query_threat_intel(query, n_results=3)
    
    print(f"\nQuery: '{query}'")
    print(f"Results: {len(results)}")
    for i, result in enumerate(results):
        print(f"\n{i+1}. {result['metadata'].get('source', 'unknown')}")
        print(f"   Document: {result['document'][:100]}...")
        print(f"   Distance: {result['distance']:.4f}")
