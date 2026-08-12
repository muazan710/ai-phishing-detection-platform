"""
Test RAG infrastructure end-to-end.
"""

import sys
sys.path.insert(0, "backend")

from services.rag_service import ThreatIntelRAG, get_rag_instance, initialize_threat_intel
import time

print("=" * 80)
print("STEP 1: CHECKING DEPENDENCIES")
print("=" * 80)

try:
    import chromadb
    print(f"✓ ChromaDB installed: {chromadb.__version__}")
except ImportError:
    print("✗ ChromaDB not installed")
    sys.exit(1)

try:
    import sentence_transformers
    print(f"✓ sentence-transformers installed: {sentence_transformers.__version__}")
except ImportError:
    print("✗ sentence-transformers not installed")
    sys.exit(1)

print("\n" + "=" * 80)
print("STEP 2: INITIALIZING RAG SYSTEM")
print("=" * 80)

rag = ThreatIntelRAG()
print(f"RAG instance created")
print(f"Collection name: {rag.collection_name}")
print(f"Persist directory: {rag.persist_directory}")

print("\n" + "=" * 80)
print("STEP 3: INGESTING THREAT INTELLIGENCE")
print("=" * 80)

start_time = time.time()

# Ingest MITRE ATT&CK (no network calls)
print("Ingesting MITRE ATT&CK techniques...")
mitre_count = rag.ingest_mitre_attack()
print(f"✓ MITRE ATT&CK: {mitre_count} documents ingested")

# Ingest sample incident writeups (no network calls)
print("Ingesting sample incident writeups...")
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
print(f"✓ Incident writeups: {incident_count} documents ingested")

# Ingest OpenPhish feed (network call - may fail)
print("Ingesting OpenPhish feed (may take time or fail if network issues)...")
try:
    openphish_count = rag.ingest_openphish_feed(limit=20)
    print(f"✓ OpenPhish: {openphish_count} documents ingested")
except Exception as e:
    print(f"✗ OpenPhish ingestion failed: {e}")
    openphish_count = 0

ingestion_time = time.time() - start_time
print(f"\nIngestion completed in {ingestion_time:.2f} seconds")

print("\n" + "=" * 80)
print("STEP 4: CHECKING COLLECTION STATS")
print("=" * 80)

stats = rag.get_collection_stats()
print(f"Collection stats: {stats}")

print("\n" + "=" * 80)
print("STEP 5: TESTING RETRIEVAL")
print("=" * 80)

# Test retrieval with a phishing-related query
query = "paypal phishing login page"
print(f"Query: '{query}'")

contexts = rag.retrieve_relevant_context(query, n_results=3)
print(f"\nRetrieved {len(contexts)} contexts:")

for i, ctx in enumerate(contexts, 1):
    print(f"\n--- Context {i} ---")
    print(f"Source: {ctx['metadata'].get('source', 'unknown')}")
    print(f"Distance: {ctx['distance']:.4f}")
    print(f"Text: {ctx['text'][:200]}...")

print("\n" + "=" * 80)
print("STEP 6: TESTING RAG EXPLANATION GENERATION")
print("=" * 80)

# Test RAG explanation (will fail if Ollama not running)
test_url = "http://paypal-secure-login.com/verify"
test_features = {"top_features": ["typosquatting", "no_https", "suspicious_tld"]}
base_explanation = "This URL appears to be a phishing site based on typosquatting patterns."

print(f"Test URL: {test_url}")
print(f"Base explanation: {base_explanation}")

try:
    rag_explanation = rag.generate_rag_explanation(
        url=test_url,
        ml_features=test_features,
        base_explanation=base_explanation
    )
    print(f"\nRAG explanation generated:")
    print(rag_explanation)
except Exception as e:
    print(f"\n✗ RAG explanation generation failed: {e}")
    print("(This is expected if Ollama is not running)")

print("\n" + "=" * 80)
print("RAG TEST COMPLETE")
print("=" * 80)
