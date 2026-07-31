"""
Phase 3: Real Phishing Feed Testing
-----------------------------------
Tests the model against real, current phishing URLs from:
- OpenPhish feed
- PhishTank feed
"""

import requests
import time
from typing import List, Dict
from datetime import datetime
import pandas as pd

from services.feature_extractor import build_feature_vector
from services.prediction_service import predict_url


class RealFeedTester:
    """Test model against real phishing feeds."""
    
    def __init__(self):
        self.results = {
            'openphish': [],
            'phishtank': [],
        }
    
    def fetch_openphish_feed(self) -> List[str]:
        """
        Fetch URLs from OpenPhish feed.
        OpenPhish provides a simple text feed of phishing URLs.
        """
        try:
            # OpenPhish feed URL (public feed)
            url = "https://openphish.com/feed.txt"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                urls = response.text.strip().split('\n')
                return [u.strip() for u in urls if u.strip()]
            else:
                print(f"Failed to fetch OpenPhish feed: {response.status_code}")
                return []
        except Exception as e:
            print(f"Error fetching OpenPhish feed: {e}")
            return []
    
    def fetch_phishtank_feed(self, api_key: str = None, limit: int = 50) -> List[str]:
        """
        Fetch URLs from PhishTank feed.
        Requires API key for full access, but has a public feed too.
        """
        try:
            # PhishTank public feed (CSV format)
            url = "https://phishtank.org/feed.php"
            params = {}
            
            if api_key:
                params['api_key'] = api_key
            
            response = requests.get(url, params=params, timeout=10)
            
            if response.status_code == 200:
                # Parse CSV (skip header)
                lines = response.text.strip().split('\n')
                urls = []
                for line in lines[1:]:  # Skip header
                    parts = line.split(',')
                    if len(parts) > 1:
                        urls.append(parts[1].strip())  # URL is usually second column
                
                return urls[:limit]  # Limit to avoid overwhelming the test
            else:
                print(f"Failed to fetch PhishTank feed: {response.status_code}")
                return []
        except Exception as e:
            print(f"Error fetching PhishTank feed: {e}")
            return []
    
    def test_urls_from_feed(self, urls: List[str], feed_name: str, model_name: str = "ensemble", limit: int = 20) -> Dict:
        """
        Test URLs from a real phishing feed.
        
        Args:
            urls: List of URLs to test
            feed_name: Name of the feed (for reporting)
            model_name: Model to use for prediction
            limit: Maximum number of URLs to test
            
        Returns:
            Dict with test results
        """
        print(f"\nTesting {feed_name} feed...")
        print(f"Total URLs in feed: {len(urls)}")
        print(f"Testing limit: {limit}")
        
        # Limit the number of URLs to test
        test_urls = urls[:limit]
        
        results = []
        detected_count = 0
        
        for i, url in enumerate(test_urls):
            print(f"Testing {i+1}/{len(test_urls)}: {url[:50]}...")
            
            try:
                prediction = predict_url(url, model_name)
                
                is_detected = prediction['prediction'] in ['1', 'phishing', 'malicious']
                if is_detected:
                    detected_count += 1
                
                results.append({
                    'url': url,
                    'prediction': prediction['prediction'],
                    'confidence': prediction['confidence'],
                    'risk_level': prediction['risk_level'],
                    'detected': is_detected,
                })
                
                # Rate limiting to avoid overwhelming the API
                time.sleep(0.1)
                
            except Exception as e:
                print(f"Error testing {url}: {e}")
                results.append({
                    'url': url,
                    'prediction': 'error',
                    'confidence': 0,
                    'risk_level': 'error',
                    'detected': False,
                })
        
        detection_rate = detected_count / len(test_urls) if test_urls else 0
        
        self.results[feed_name] = {
            'total_in_feed': len(urls),
            'tested': len(test_urls),
            'detected': detected_count,
            'detection_rate': detection_rate,
            'results': results,
        }
        
        print(f"\n{feed_name} Results:")
        print(f"  Tested: {len(test_urls)}")
        print(f"  Detected as phishing: {detected_count}")
        print(f"  Detection rate: {detection_rate:.2%}")
        
        return self.results[feed_name]
    
    def run_full_feed_test(self, phishtank_api_key: str = None, limit: int = 20) -> Dict:
        """Run tests against all real phishing feeds."""
        print("="*60)
        print("REAL PHISHING FEED TEST")
        print("="*60)
        
        # Test OpenPhish
        openphish_urls = self.fetch_openphish_feed()
        if openphish_urls:
            self.test_urls_from_feed(openphish_urls, 'openphish', limit=limit)
        else:
            print("Skipping OpenPhish (no URLs fetched)")
        
        # Test PhishTank
        phishtank_urls = self.fetch_phishtank_feed(phishtank_api_key, limit=limit * 2)
        if phishtank_urls:
            self.test_urls_from_feed(phishtank_urls, 'phishtank', limit=limit)
        else:
            print("Skipping PhishTank (no URLs fetched)")
        
        return self.results
    
    def generate_report(self) -> str:
        """Generate a markdown report of the real feed test results."""
        report = "# Real Phishing Feed Test Report\n\n"
        report += f"Test Date: {datetime.now()}\n\n"
        
        report += "## Detection Rates\n\n"
        report += "| Feed | Total in Feed | Tested | Detected | Detection Rate |\n"
        report += "|------|--------------|--------|----------|---------------|\n"
        
        for feed_name, results in self.results.items():
            report += f"| {feed_name} | {results['total_in_feed']} | "
            report += f"{results['tested']} | {results['detected']} | {results['detection_rate']:.2%} |\n"
        
        report += "\n## Detailed Results\n\n"
        
        for feed_name, results in self.results.items():
            report += f"### {feed_name}\n\n"
            report += f"- Detection Rate: {results['detection_rate']:.2%}\n"
            report += f"- Total in Feed: {results['total_in_feed']}\n"
            report += f"- Tested: {results['tested']}\n"
            report += f"- Detected as Phishing: {results['detected']}\n\n"
            
            # Show missed detections
            missed = [r for r in results['results'] if not r['detected'] and r['prediction'] != 'error']
            if missed:
                report += "#### Missed Detections (False Negatives):\n\n"
                for r in missed[:5]:
                    report += f"- `{r['url']}` (predicted: {r['prediction']}, confidence: {r['confidence']:.2%})\n"
                report += "\n"
            
            # Show high-confidence detections
            detected = [r for r in results['results'] if r['detected']]
            detected.sort(key=lambda x: x['confidence'], reverse=True)
            if detected:
                report += "#### High-Confidence Detections:\n\n"
                for r in detected[:5]:
                    report += f"- `{r['url']}` (confidence: {r['confidence']:.2%})\n"
                report += "\n"
        
        report += "## Analysis\n\n"
        
        # Calculate overall detection rate
        total_tested = sum(r['tested'] for r in self.results.values())
        total_detected = sum(r['detected'] for r in self.results.values())
        overall_rate = total_detected / total_tested if total_tested > 0 else 0
        
        report += f"**Overall Detection Rate:** {overall_rate:.2%}\n\n"
        
        if overall_rate < 0.8:
            report += "⚠️ **Warning:** Detection rate is below 80%. The model may not generalize well to real-world phishing patterns.\n"
            report += "Recommendation: Retrain model with more diverse real-world phishing data.\n\n"
        elif overall_rate < 0.9:
            report += "⚠️ **Caution:** Detection rate is below 90%. Consider adding more real-world examples to training data.\n\n"
        else:
            report += "✅ **Good:** Detection rate is above 90%. Model generalizes well to real-world phishing patterns.\n\n"
        
        return report


if __name__ == '__main__':
    # Optional: Provide PhishTank API key for full access
    phishtank_api_key = None  # Set your API key here
    
    tester = RealFeedTester()
    results = tester.run_full_feed_test(phishtank_api_key=phishtank_api_key, limit=10)
    
    report = tester.generate_report()
    
    # Save report
    with open('real_feed_test_report.md', 'w') as f:
        f.write(report)
    
    print("\n" + "="*60)
    print("REPORT GENERATED: real_feed_test_report.md")
    print("="*60)
