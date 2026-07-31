"""
Phase 6: RAG Evaluation with Ragas
----------------------------------
Evaluates RAG quality using Ragas framework:
- Faithfulness: Does the explanation stick to retrieved context?
- Context Relevance: Is the retrieved context actually relevant?
- Answer Relevance: Does the explanation answer the question?
"""

import os
from typing import List, Dict
import structlog

try:
    from ragas import evaluate
    from ragas.metrics import faithfulness, context_relevance, answer_relevance
    from datasets import Dataset
    RAGAS_AVAILABLE = True
except ImportError:
    RAGAS_AVAILABLE = False
    print("[rag_evaluation] Ragas not installed. Install with: pip install ragas datasets")

from services.rag_service import get_rag_instance

logger = structlog.get_logger()


class RAGEvaluator:
    """Evaluate RAG system quality."""
    
    def __init__(self):
        self.rag = get_rag_instance()
    
    def create_evaluation_dataset(self) -> Dict:
        """Create a dataset for RAG evaluation."""
        # Sample test cases with ground truth
        test_cases = [
            {
                "question": "Is paypal-secure-login.com a phishing site?",
                "url": "https://paypal-secure-login.com",
                "ground_truth": "Yes, this is a known phishing pattern targeting PayPal users with fake login pages.",
                "contexts": ["Phishing URL detected: paypal-secure-login.com. This URL was flagged by OpenPhish as a known phishing site."],
            },
            {
                "question": "What are common phishing techniques?",
                "url": "https://example.com",
                "ground_truth": "Common techniques include spearphishing links, credential harvesting, and fake login pages.",
                "contexts": ["Phishing (T1566): Adversaries may send phishing messages to gain access to victim systems.", "Spearphishing Link (T1566.002): Adversaries may send spearphishing emails with a malicious link."],
            },
            {
                "question": "Is this URL safe?",
                "url": "https://www.google.com",
                "ground_truth": "Yes, this is a legitimate Google domain.",
                "contexts": [],
            },
            {
                "question": "What indicates a phishing URL?",
                "url": "https://amazon-update-account.com",
                "ground_truth": "Indicators include brand impersonation, urgent language, and fake login pages.",
                "contexts": ["Phishing URL detected: amazon-update-account.com. This URL was flagged by OpenPhish as a known phishing site."],
            },
            {
                "question": "How do attackers use phishing?",
                "url": "https://example.com",
                "ground_truth": "Attackers use phishing to steal credentials, deliver malware, and gain initial access.",
                "contexts": ["Phishing (T1566): Adversaries may send phishing messages to gain access to victim systems.", "Phishing for Information (T1598): Adversaries may send phishing messages to elicit sensitive information from victims."],
            },
        ]
        
        return test_cases
    
    def generate_rag_answers(self, test_cases: List[Dict]) -> List[Dict]:
        """Generate RAG answers for test cases."""
        results = []
        
        for case in test_cases:
            try:
                # Retrieve context
                contexts = self.rag.retrieve_relevant_context(case["question"], n_results=3)
                context_texts = [ctx["text"] for ctx in contexts]
                
                # Generate explanation
                ml_features = {"top_features": ["domain_age", "has_https", "url_length"]}
                base_explanation = f"Model prediction: phishing. Features: {ml_features['top_features']}"
                
                rag_explanation = self.rag.generate_rag_explanation(
                    case["url"],
                    ml_features,
                    base_explanation
                )
                
                results.append({
                    "question": case["question"],
                    "answer": rag_explanation,
                    "contexts": context_texts if context_texts else ["No relevant context found"],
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
        
        report += "\n## Before vs After Comparison\n\n"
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
            report += f"**RAG Answer:** {result['answer'][:200]}...\n\n"
            report += f"**Ground Truth:** {result['ground_truth']}\n\n"
            report += "---\n\n"
        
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
