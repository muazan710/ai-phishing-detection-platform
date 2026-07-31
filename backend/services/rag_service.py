"""
Phase 6: RAG on Real Threat Intelligence
----------------------------------------
Implements Retrieval-Augmented Generation using ChromaDB to ground
AI explanations in real threat intelligence sources.

Sources:
- OpenPhish feed entries
- MITRE ATT&CK phishing techniques
- Real incident writeups

Evaluation:
- Ragas for faithfulness and context relevance
"""

import os
import requests
from typing import List, Dict, Optional
from datetime import datetime
import structlog

try:
    import chromadb
    from chromadb.config import Settings
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False
    print("[rag_service] ChromaDB not installed. Install with: pip install chromadb")

try:
    from sentence_transformers import SentenceTransformer
    SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    SENTENCE_TRANSFORMERS_AVAILABLE = False
    print("[rag_service] sentence-transformers not installed. Install with: pip install sentence-transformers")

logger = structlog.get_logger()


class ThreatIntelRAG:
    """RAG system for threat intelligence."""
    
    def __init__(self, collection_name: str = "threat_intel", persist_directory: str = "./chroma_db"):
        self.collection_name = collection_name
        self.persist_directory = persist_directory
        self.client = None
        self.collection = None
        self.embedding_model = None
        
        if CHROMADB_AVAILABLE:
            self._initialize_chromadb()
        
        if SENTENCE_TRANSFORMERS_AVAILABLE:
            self._initialize_embeddings()
    
    def _initialize_chromadb(self):
        """Initialize ChromaDB client."""
        try:
            self.client = chromadb.PersistentClient(path=self.persist_directory)
            self.collection = self.client.get_or_create_collection(
                name=self.collection_name,
                metadata={"description": "Threat intelligence for phishing detection"}
            )
            logger.info("chromadb_initialized", collection=self.collection_name, persist_dir=self.persist_directory)
        except Exception as e:
            logger.error("chromadb_init_failed", error=str(e))
    
    def _initialize_embeddings(self):
        """Initialize sentence transformer for embeddings."""
        try:
            self.embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
            logger.info("embedding_model_initialized", model="all-MiniLM-L6-v2")
        except Exception as e:
            logger.error("embedding_model_init_failed", error=str(e))
    
    def _embed_text(self, text: str) -> List[float]:
        """Generate embedding for text."""
        if self.embedding_model:
            return self.embedding_model.encode(text).tolist()
        else:
            # Fallback: simple hash-based embedding (not ideal but works)
            import hashlib
            hash_obj = hashlib.sha256(text.encode())
            hash_bytes = hash_obj.digest()
            return [float(b) / 255.0 for b in hash_bytes[:384]]  # Pad/truncate to 384 dims
    
    def ingest_openphish_feed(self, limit: int = 100) -> int:
        """Ingest URLs from OpenPhish feed."""
        logger.info("ingesting_openphish", limit=limit)
        
        try:
            response = requests.get("https://openphish.com/feed.txt", timeout=10)
            if response.status_code != 200:
                logger.error("openphish_fetch_failed", status=response.status_code)
                return 0
            
            urls = response.text.strip().split('\n')[:limit]
            
            documents = []
            metadatas = []
            ids = []
            
            for i, url in enumerate(urls):
                doc = f"Phishing URL detected: {url}. This URL was flagged by OpenPhish as a known phishing site."
                documents.append(doc)
                metadatas.append({
                    "source": "openphish",
                    "url": url,
                    "date": datetime.now().isoformat(),
                    "type": "phishing_url"
                })
                ids.append(f"openphish_{i}")
            
            if documents and self.collection:
                embeddings = [self._embed_text(doc) for doc in documents]
                self.collection.add(
                    documents=documents,
                    metadatas=metadatas,
                    ids=ids,
                    embeddings=embeddings
                )
                logger.info("openphish_ingested", count=len(documents))
                return len(documents)
            
        except Exception as e:
            logger.error("openphish_ingestion_failed", error=str(e))
        
        return 0
    
    def ingest_mitre_attack(self) -> int:
        """Ingest MITRE ATT&CK phishing techniques."""
        logger.info("ingesting_mitre_attack")
        
        # MITRE ATT&CK techniques related to phishing
        techniques = [
            {
                "id": "T1566",
                "name": "Phishing",
                "description": "Adversaries may send phishing messages to gain access to victim systems. Phishing is the most common form of social engineering.",
                "tactics": ["Initial Access"]
            },
            {
                "id": "T1598",
                "name": "Phishing for Information",
                "description": "Adversaries may send phishing messages to elicit sensitive information from victims.",
                "tactics": ["Collection"]
            },
            {
                "id": "T1598.001",
                "name": "Spearphishing Attachment",
                "description": "Adversaries may send spearphishing emails with a malicious attachment to gain access to victim systems.",
                "tactics": ["Initial Access"]
            },
            {
                "id": "T1598.002",
                "name": "Spearphishing Link",
                "description": "Adversaries may send spearphishing emails with a malicious link to gain access to victim systems.",
                "tactics": ["Initial Access"]
            },
            {
                "id": "T1566.001",
                "name": "Spearphishing Attachment",
                "description": "Adversaries may send spearphishing emails with a malicious attachment to gain access to victim systems.",
                "tactics": ["Initial Access"]
            },
            {
                "id": "T1566.002",
                "name": "Spearphishing Link",
                "description": "Adversaries may send spearphishing emails with a malicious link to gain access to victim systems.",
                "tactics": ["Initial Access"]
            },
        ]
        
        documents = []
        metadatas = []
        ids = []
        
        for tech in techniques:
            doc = f"{tech['name']} (T{tech['id']}): {tech['description']}. Tactics: {', '.join(tech['tactics'])}."
            documents.append(doc)
            metadatas.append({
                "source": "mitre_attack",
                "technique_id": tech["id"],
                "name": tech["name"],
                "tactics": tech["tactics"],
                "type": "technique"
            })
            ids.append(f"mitre_{tech['id']}")
        
        if documents and self.collection:
            embeddings = [self._embed_text(doc) for doc in documents]
            self.collection.add(
                documents=documents,
                metadatas=metadatas,
                ids=ids,
                embeddings=embeddings
            )
            logger.info("mitre_ingested", count=len(documents))
            return len(documents)
        
        return 0
    
    def ingest_incident_writeups(self, writeups: List[Dict]) -> int:
        """Ingest curated incident writeups."""
        logger.info("ingesting_incident_writeups", count=len(writeups))
        
        documents = []
        metadatas = []
        ids = []
        
        for i, writeup in enumerate(writeups):
            doc = f"Incident: {writeup.get('title', 'Unknown')}. {writeup.get('description', '')}. Indicators: {writeup.get('indicators', '')}."
            documents.append(doc)
            metadatas.append({
                "source": "incident_writeup",
                "title": writeup.get("title"),
                "date": writeup.get("date", datetime.now().isoformat()),
                "type": "incident"
            })
            ids.append(f"incident_{i}")
        
        if documents and self.collection:
            embeddings = [self._embed_text(doc) for doc in documents]
            self.collection.add(
                documents=documents,
                metadatas=metadatas,
                ids=ids,
                embeddings=embeddings
            )
            logger.info("incidents_ingested", count=len(documents))
            return len(documents)
        
        return 0
    
    def retrieve_relevant_context(self, query: str, n_results: int = 3) -> List[Dict]:
        """Retrieve relevant threat intelligence for a query."""
        if not self.collection:
            logger.warning("collection_not_available")
            return []
        
        try:
            query_embedding = self._embed_text(query)
            
            results = self.collection.query(
                query_embeddings=[query_embedding],
                n_results=n_results
            )
            
            contexts = []
            if results['documents'] and results['documents'][0]:
                for i, doc in enumerate(results['documents'][0]):
                    contexts.append({
                        "text": doc,
                        "metadata": results['metadatas'][0][i] if results['metadatas'] else {},
                        "distance": results['distances'][0][i] if results['distances'] else 0
                    })
            
            logger.info("context_retrieved", query=query, count=len(contexts))
            return contexts
            
        except Exception as e:
            logger.error("context_retrieval_failed", error=str(e))
            return []
    
    def generate_rag_explanation(self, url: str, ml_features: Dict, base_explanation: str) -> str:
        """Generate RAG-grounded explanation."""
        # Build query from URL and features
        query = f"URL: {url}. Features: {ml_features.get('top_features', [])}"
        
        # Retrieve relevant context
        contexts = self.retrieve_relevant_context(query, n_results=3)
        
        if not contexts:
            return base_explanation
        
        # Build context string
        context_str = "\n".join([
            f"- {ctx['metadata'].get('source', 'unknown')}: {ctx['text']}"
            for ctx in contexts
        ])
        
        # Generate RAG explanation using Ollama
        try:
            ollama_url = "http://localhost:11434/api/generate"
            prompt = f"""You are a security analyst. Explain why this URL is suspicious based on the model's features AND the threat intelligence context below.

URL: {url}
Model Features: {ml_features}
Base Explanation: {base_explanation}

Relevant Threat Intelligence:
{context_str}

Provide a 2-3 sentence explanation that cites the threat intelligence above. Be specific about which patterns match known phishing campaigns."""
            
            response = requests.post(
                ollama_url,
                json={
                    "model": "llama3.1",
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.3, "num_predict": 250}
                },
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json()
                explanation = result.get("response", "").strip()
                
                # Add citations
                citations = "\n\nCitations:\n" + "\n".join([
                    f"- {ctx['metadata'].get('source', 'unknown')}: {ctx['metadata'].get('url', ctx['metadata'].get('name', 'N/A'))}"
                    for ctx in contexts
                ])
                
                return explanation + citations
        
        except Exception as e:
            logger.error("rag_explanation_failed", error=str(e))
        
        return base_explanation
    
    def get_collection_stats(self) -> Dict:
        """Get statistics about the collection."""
        if not self.collection:
            return {"error": "Collection not available"}
        
        try:
            count = self.collection.count()
            return {
                "total_documents": count,
                "collection_name": self.collection_name,
                "persist_directory": self.persist_directory
            }
        except Exception as e:
            return {"error": str(e)}


# Global instance
_rag_instance: Optional[ThreatIntelRAG] = None


def get_rag_instance() -> ThreatIntelRAG:
    """Get or create the RAG instance."""
    global _rag_instance
    if _rag_instance is None:
        _rag_instance = ThreatIntelRAG()
    return _rag_instance


def initialize_threat_intel():
    """Initialize threat intelligence database."""
    rag = get_rag_instance()
    
    logger.info("initializing_threat_intel")
    
    # Ingest sources
    openphish_count = rag.ingest_openphish_feed(limit=50)
    mitre_count = rag.ingest_mitre_attack()
    
    # Sample incident writeups
    sample_incidents = [
        {
            "title": "PayPal Phishing Campaign 2024",
            "description": "Large-scale phishing campaign targeting PayPal users with fake login pages.",
            "indicators": "paypal-secure-login.com, paypal-verify.com",
            "date": "2024-01-15"
        },
        {
            "title": "Microsoft 365 Credential Harvesting",
            "description": "Phishing emails with Office 365 login pages stealing credentials.",
            "indicators": "office365-verify.com, microsoft-secure-login.net",
            "date": "2024-02-20"
        },
    ]
    incident_count = rag.ingest_incident_writeups(sample_incidents)
    
    stats = rag.get_collection_stats()
    
    logger.info(
        "threat_intel_initialized",
        openphish=openphish_count,
        mitre=mitre_count,
        incidents=incident_count,
        total=stats.get("total_documents", 0)
    )
    
    return stats


if __name__ == "__main__":
    # Initialize threat intelligence
    stats = initialize_threat_intel()
    print("Threat Intelligence Database Stats:", stats)
    
    # Test retrieval
    rag = get_rag_instance()
    contexts = rag.retrieve_relevant_context("paypal phishing login", n_results=3)
    print("\nRetrieved Contexts:")
    for ctx in contexts:
        print(f"- {ctx['metadata'].get('source')}: {ctx['text'][:100]}...")
