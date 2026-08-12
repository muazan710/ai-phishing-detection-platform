"""
Real Phishing URL Fetcher

Fetches current phishing URLs from OpenPhish and PhishTank feeds to test
model generalization beyond synthetic training data.
"""

import requests
import json
import time
from pathlib import Path
from typing import List, Dict, Set
from datetime import datetime
import sys

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))


class RealPhishingURLFetcher:
    """Fetches real phishing URLs from public feeds"""
    
    def __init__(self):
        self.urls = []
        self.metadata = {}
    
    def fetch_openphish(self, limit: int = 100) -> List[str]:
        """
        Fetch URLs from OpenPhish feed
        OpenPhish provides a free RSS feed with current phishing URLs
        """
        print("Fetching from OpenPhish...")
        
        try:
            # OpenPhish RSS feed (free, no API key required)
            response = requests.get(
                "https://openphish.com/feed.txt",
                timeout=30
            )
            response.raise_for_status()
            
            # Parse the feed (plain text with one URL per line)
            urls = []
            for line in response.text.split('\n'):
                url = line.strip()
                if url and url.startswith('http'):
                    urls.append(url)
                    if len(urls) >= limit:
                        break
            
            print(f"✓ Fetched {len(urls)} URLs from OpenPhish")
            self.metadata['openphish'] = {
                'count': len(urls),
                'timestamp': datetime.now().isoformat(),
                'source': 'https://openphish.com/feed.txt'
            }
            
            return urls
            
        except Exception as e:
            print(f"✗ Failed to fetch from OpenPhish: {e}")
            return []
    
    def fetch_phishtank(self, api_key: str = None, limit: int = 100) -> List[str]:
        """
        Fetch URLs from PhishTank
        PhishTank requires an API key (free registration)
        """
        print("Fetching from PhishTank...")
        
        if not api_key:
            print("⚠ No PhishTank API key provided, skipping")
            print("  Get free API key at: https://www.phishtank.com/api_info.php")
            return []
        
        try:
            # PhishTank API endpoint
            response = requests.get(
                f"https://phishtank.appspot.com/feeds/api/v1/valid_phish_sites.php?api_key={api_key}",
                timeout=30
            )
            response.raise_for_status()
            
            # Parse the feed (XML format)
            import xml.etree.ElementTree as ET
            root = ET.fromstring(response.text)
            
            urls = []
            for entry in root.findall('.//entry'):
                url_elem = entry.find('url')
                if url_elem is not None:
                    url = url_elem.text
                    if url:
                        urls.append(url)
                        if len(urls) >= limit:
                            break
            
            print(f"✓ Fetched {len(urls)} URLs from PhishTank")
            self.metadata['phishtank'] = {
                'count': len(urls),
                'timestamp': datetime.now().isoformat(),
                'source': 'PhishTank API'
            }
            
            return urls
            
        except Exception as e:
            print(f"✗ Failed to fetch from PhishTank: {e}")
            return []
    
    def fetch_phishtank_csv(self, limit: int = 100) -> List[str]:
        """
        Fetch URLs from PhishTank CSV feed (no API key required, but limited)
        """
        print("Fetching from PhishTank CSV feed...")
        
        try:
            # PhishTank provides a CSV feed (limited, no API key)
            response = requests.get(
                "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishtank/verified_valid_online.csv",
                timeout=30
            )
            response.raise_for_status()
            
            # Parse CSV (skip header)
            urls = []
            lines = response.text.split('\n')
            for line in lines[1:]:  # Skip header
                parts = line.split(',')
                if len(parts) > 0:
                    url = parts[0].strip()
                    if url and url.startswith('http'):
                        urls.append(url)
                        if len(urls) >= limit:
                            break
            
            print(f"✓ Fetched {len(urls)} URLs from PhishTank CSV")
            self.metadata['phishtank_csv'] = {
                'count': len(urls),
                'timestamp': datetime.now().isoformat(),
                'source': 'PhishTank CSV (GitHub mirror)'
            }
            
            return urls
            
        except Exception as e:
            print(f"✗ Failed to fetch from PhishTank CSV: {e}")
            return []
    
    def fetch_urlhaus(self, limit: int = 100) -> List[str]:
        """
        Fetch URLs from URLHaus (malware URL feed, includes phishing)
        """
        print("Fetching from URLHaus...")
        
        try:
            # URLHaus provides a CSV feed
            response = requests.get(
                "https://urlhaus.abuse.ch/downloads/csv_recent/",
                timeout=30
            )
            response.raise_for_status()
            
            # Parse CSV (skip header and comments)
            urls = []
            lines = response.text.split('\n')
            for line in lines:
                if line.startswith('#') or not line.strip():
                    continue
                parts = line.split(',')
                if len(parts) > 2:
                    url = parts[2].strip()  # URL is in 3rd column
                    if url and url.startswith('http'):
                        urls.append(url)
                        if len(urls) >= limit:
                            break
            
            print(f"✓ Fetched {len(urls)} URLs from URLHaus")
            self.metadata['urlhaus'] = {
                'count': len(urls),
                'timestamp': datetime.now().isoformat(),
                'source': 'URLHaus CSV'
            }
            
            return urls
            
        except Exception as e:
            print(f"✗ Failed to fetch from URLHaus: {e}")
            return []
    
    def deduplicate_urls(self, url_lists: List[List[str]]) -> List[str]:
        """Deduplicate URLs across all sources"""
        all_urls = set()
        for url_list in url_lists:
            all_urls.update(url_list)
        
        deduplicated = list(all_urls)
        print(f"✓ Deduplicated: {sum(len(l) for l in url_lists)} → {len(deduplicated)} URLs")
        
        return deduplicated
    
    def save_urls(self, urls: List[str], output_path: str = "real_phishing_urls.json"):
        """Save fetched URLs to JSON file"""
        output_file = Path(__file__).parent.parent.parent / output_path
        
        data = {
            'metadata': self.metadata,
            'total_urls': len(urls),
            'urls': urls,
            'fetched_at': datetime.now().isoformat()
        }
        
        with open(output_file, 'w') as f:
            json.dump(data, f, indent=2)
        
        print(f"✓ Saved {len(urls)} URLs to {output_file}")
    
    def load_urls(self, input_path: str = "real_phishing_urls.json") -> List[str]:
        """Load previously fetched URLs from JSON file"""
        input_file = Path(__file__).parent.parent.parent / input_path
        
        if not input_file.exists():
            print(f"✗ File not found: {input_file}")
            return []
        
        with open(input_file, 'r') as f:
            data = json.load(f)
        
        print(f"✓ Loaded {len(data['urls'])} URLs from {input_file}")
        self.metadata = data.get('metadata', {})
        
        return data['urls']


def main():
    """Main execution"""
    fetcher = RealPhishingURLFetcher()
    
    print("="*60)
    print("REAL PHISHING URL FETCHER")
    print("="*60)
    
    # Try to load existing URLs first
    existing_urls = fetcher.load_urls()
    if existing_urls:
        print(f"\nUsing {len(existing_urls)} previously fetched URLs")
        print("To fetch fresh URLs, delete real_phishing_urls.json and run again")
        return existing_urls
    
    # Fetch from all available sources
    url_lists = []
    
    # OpenPhish (free, no API key)
    openphish_urls = fetcher.fetch_openphish(limit=100)
    if openphish_urls:
        url_lists.append(openphish_urls)
    
    # PhishTank CSV (free, no API key)
    phishtank_urls = fetcher.fetch_phishtank_csv(limit=100)
    if phishtank_urls:
        url_lists.append(phishtank_urls)
    
    # URLHaus (free, no API key)
    urlhaus_urls = fetcher.fetch_urlhaus(limit=100)
    if urlhaus_urls:
        url_lists.append(urlhaus_urls)
    
    # Deduplicate
    all_urls = fetcher.deduplicate_urls(url_lists)
    
    if not all_urls:
        print("\n✗ No URLs fetched from any source")
        print("  Check your internet connection and try again")
        return []
    
    # Save to file
    fetcher.save_urls(all_urls)
    
    print(f"\n{'='*60}")
    print(f"TOTAL: {len(all_urls)} unique real phishing URLs")
    print(f"{'='*60}")
    
    return all_urls


if __name__ == "__main__":
    main()
