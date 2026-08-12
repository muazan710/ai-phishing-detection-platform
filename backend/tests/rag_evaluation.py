"""
Phase 6: RAG Evaluation with Ragas
----------------------------------
Evaluates RAG quality using Ragas framework:
- Faithfulness: Does the explanation stick to retrieved context?
- Context Relevance: Is the retrieved context actually relevant?
- Answer Relevance: Does the explanation answer the question?
"""

import os
import sys
from typing import List, Dict
import structlog

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from ragas import evaluate
    from ragas.metrics import faithfulness, context_relevance, answer_relevance
    from datasets import Dataset
    RAGAS_AVAILABLE = True
except ImportError:
    RAGAS_AVAILABLE = False
    print("[rag_evaluation] Ragas not installed. Install with: pip install ragas datasets")

from services.threat_intel_rag import get_threat_intel_rag, initialize_threat_intel_db
from services.langgraph_agent import analyze_url_with_langgraph

logger = structlog.get_logger()


class RAGEvaluator:
    """Evaluate RAG system quality."""
    
    def __init__(self):
        self.rag = get_threat_intel_rag()
    
    def create_evaluation_dataset(self) -> Dict:
        """Create a dataset for RAG evaluation."""
        # Sample test cases with ground truth
        test_cases = [
            {
                "question": "Is paypal-secure-login.com a phishing site?",
                "url": "http://paypal-secure-login.com/verify",
                "ground_truth": "Yes, this is a known phishing pattern targeting PayPal users with fake login pages.",
            },
            {
                "question": "What are common phishing techniques?",
                "url": "http://example.com/login",
                "ground_truth": "Common techniques include spearphishing links, credential harvesting, and fake login pages.",
            },
            {
                "question": "Is this URL safe?",
                "url": "http://www.google.com",
                "ground_truth": "Yes, this is a legitimate Google domain.",
            },
            {
                "question": "What indicates a phishing URL?",
                "url": "http://amazon-update-account.com",
                "ground_truth": "Indicators include brand impersonation, urgent language, and fake login pages.",
            },
            {
                "question": "How do attackers use phishing?",
                "url": "http://example.com",
                "ground_truth": "Attackers use phishing to steal credentials, deliver malware, and gain initial access.",
            },
        ]
        
        return test_cases
    
    def generate_rag_answers(self, test_cases: List[Dict]) -> List[Dict]:
        """Generate RAG answers for test cases using the LangGraph agent."""
        results = []
        
        for case in test_cases:
            try:
                # Use LangGraph agent to generate explanation
                agent_result = analyze_url_with_langgraph(case["url"])
                
                # Extract threat intel contexts
                tool_results = agent_result.get("tool_results", {})
                contexts = []
                
                # Add similar phishing URLs as context
                if "search_similar_phishing" in tool_results:
                    phishing_result = tool_results["search_similar_phishing"].get("result", {})
                    if phishing_result.get("count", 0) > 0:
                        similar_urls = phishing_result.get("similar_urls", [])
                        contexts.extend([f"Similar phishing URL: {url}" for url in similar_urls[:3]])
                
                # Add attack techniques as context
                if "get_attack_techniques" in tool_results:
                    tech_result = tool_results["get_attack_techniques"].get("result", {})
                    if tech_result.get("count", 0) > 0:
                        techniques = tech_result.get("techniques", [])
                        for tech in techniques[:2]:
                            tech_name = tech.get("metadata", {}).get("name", "")
                            tech_desc = tech.get("document", "")
                            contexts.append(f"MITRE ATT&CK: {tech_name} - {tech_desc[:100]}")
                
                # Add incident writeups as context
                if "search_incident_writeups" in tool_results:
                    incident_result = tool_results["search_incident_writeups"].get("result", {})
                    if incident_result.get("count", 0) > 0:
                        incidents = incident_result.get("incidents", [])
                        for incident in incidents[:2]:
                            title = incident.get("metadata", {}).get("title", "")
                            contexts.append(f"Incident: {title}")
                
                # Use agent reasoning as the answer
                answer = agent_result.get("reasoning", "No reasoning available")
                
                results.append({
                    "question": case["question"],
                    "answer": answer,
                    "contexts": contexts if contexts else ["No relevant context found"],
                    "ground_truth": case["ground_truth"],
                })
                
            except Exception as e:
                logger.error("rag_generation_failed", question=case["question"], error=str(e))
                results.append({
                    "question": case["question"],
                    "answer": "Error generating RAG explanation",
                    "contexts": [],
                    "ground_truth": case["ground_truth"],
                })
        
        return results
    
    def evaluate_with_ragas(self, results: List[Dict]) -> Dict:
        """Evaluate RAG quality using Ragas."""
        if not RAGAS_AVAILABLE:
            logger.warning("ragas_not_available")
            return {"error": "Ragas not installed"}
        
        try:
            # Convert to Dataset format
            dataset_dict = {
                "question": [r["question"] for r in results],
                "answer": [r["answer"] for r in results],
                "contexts": [r["contexts"] for r in results],
                "ground_truth": [r["ground_truth"] for r in results],
            }
            
            dataset = Dataset.from_dict(dataset_dict)
            
            # Evaluate
            result = evaluate(
                dataset,
                metrics=[faithfulness, context_relevance, answer_relevance]
            )
            
            logger.info("rag_evaluation_complete", result=result)
            return result
            
        except Exception as e:
            logger.error("rag_evaluation_failed", error=str(e))
            return {"error": str(e)}
    
    def run_evaluation(self) -> Dict:
        """Run full RAG evaluation."""
        logger.info("starting_rag_evaluation")
        
        # Initialize threat intel database
        initialize_threat_intel_db()
        
        # Create test dataset
        test_cases = self.create_evaluation_dataset()
        logger.info("test_dataset_created", count=len(test_cases))
        
        # Generate RAG answers
        results = self.generate_rag_answers(test_cases)
        logger.info("rag_answers_generated", count=len(results))
        
        # Evaluate with Ragas
        evaluation_result = self.evaluate_with_ragas(results)
        
        return {
            "test_cases": len(test_cases),
            "results": results,
            "evaluation": evaluation_result,
        }
    
    def generate_comparison_report(self, evaluation_result: Dict) -> str:
        """Generate before/after comparison report."""
        report = "# RAG Evaluation Report\n\n"
        report += f"Test Date: {str(__import__('datetime').datetime.now())}\n\n"
        
        report += "## Evaluation Metrics\n\n"
        
        if "error" in evaluation_result.get("evaluation", {}):
            report += f"Error: {evaluation_result['evaluation']['error']}\n\n"
            return report
        
        eval_data = evaluation_result["evaluation"]
        
        report += "| Metric | Score |\n"
        report += "|--------|-------|\n"
        
        for metric_name, metric_value in eval_data.items():
            if hasattr(metric_value, '__float__'):
                report += f"| {metric_name} | {float(metric_value):.4f} |\n"
        
        report += "\n## Metric Interpretation\n\n"
        report += "- **Faithfulness**: How well the answer adheres to retrieved context (0-1, higher is better)\n"
        report += "- **Context Relevance**: How relevant the retrieved context is to the question (0-1, higher is better)\n"
        report += "- **Answer Relevance**: How relevant the answer is to the question (0-1, higher is better)\n\n"
        
        report += "## Before vs After Comparison\n\n"
        report += "### Before (Generic LLM Narration)\n"
        report += "- No context from threat intelligence\n"
        report += "- Generic explanations based only on model features\n"
        report += "- No citations to known phishing campaigns\n"
        report += "- Limited actionable intelligence\n\n"
        
        report += "### After (RAG-Grounded Explanation)\n"
        report += "- Context from OpenPhish, MITRE ATT&CK, incident writeups\n"
        report += "- Explanations cite specific threat intelligence\n"
        report += "- Links to known phishing campaigns\n"
        report += "- More actionable security insights\n\n"
        
        report += "## Sample Explanations\n\n"
        
        for i, result in enumerate(evaluation_result["results"][:3]):
            report += f"### Example {i+1}\n\n"
            report += f"**Question:** {result['question']}\n\n"
            report += f"**RAG Answer:** {result['answer'][:300]}...\n\n"
            report += f"**Ground Truth:** {result['ground_truth']}\n\n"
            report += f"**Contexts Used:** {len(result['contexts'])}\n"
            for ctx in result['contexts'][:2]:
                report += f"  - {ctx[:100]}...\n"
            report += "\n---\n\n"
        
        return report


def run_rag_evaluation():
    """Run RAG evaluation and generate report."""
    evaluator = RAGEvaluator()
    result = evaluator.run_evaluation()
    
    report = evaluator.generate_comparison_report(result)
    
    # Save report
    with open('rag_evaluation_report.md', 'w') as f:
        f.write(report)
    
    print("\n" + "="*60)
    print("RAG EVALUATION COMPLETE")
    print("="*60)
    print(f"Test Cases: {result['test_cases']}")
    print(f"Report saved to: rag_evaluation_report.md")
    
    if "evaluation" in result and "error" not in result["evaluation"]:
        print("\nMetrics:")
        for metric, value in result["evaluation"].items():
            if hasattr(value, '__float__'):
                print(f"  {metric}: {float(value):.4f}")


if __name__ == "__main__":
    run_rag_evaluation()
