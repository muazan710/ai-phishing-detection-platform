"""
Training Dataset Augmentation with Real Phishing URLs

Adds real phishing URLs from OpenPhish to the training dataset to improve
model generalization and adversarial robustness.
"""

import sys
import json
import pandas as pd
from pathlib import Path
from typing import List, Dict

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from services.feature_extractor import extract_features


def load_real_phishing_urls(path: str = "real_phishing_urls.json") -> List[str]:
    """Load real phishing URLs from file"""
    input_file = Path(__file__).parent.parent.parent / path
    
    if not input_file.exists():
        print(f"✗ Real phishing URLs file not found: {path}")
        return []
    
    with open(input_file, 'r') as f:
        data = json.load(f)
    
    urls = data.get('urls', [])
    print(f"✓ Loaded {len(urls)} real phishing URLs from {path}")
    
    return urls


def extract_features_for_urls(urls: List[str]) -> pd.DataFrame:
    """Extract features for a list of URLs"""
    print(f"Extracting features for {len(urls)} URLs...")
    
    features_list = []
    for i, url in enumerate(urls):
        try:
            features = extract_features(url)
            # Remove internal flags (start with _)
            clean_features = {k: v for k, v in features.items() if not k.startswith('_')}
            clean_features['url'] = url
            clean_features['label'] = 1  # All real phishing URLs are phishing
            features_list.append(clean_features)
            
            if (i + 1) % 10 == 0:
                print(f"  Processed {i + 1}/{len(urls)} URLs...")
                
        except Exception as e:
            print(f"  ERROR processing {url}: {e}")
    
    print(f"✓ Extracted features for {len(features_list)} URLs")
    
    return pd.DataFrame(features_list)


def load_master_dataset() -> pd.DataFrame:
    """Load the master training dataset"""
    master_path = Path(__file__).parent.parent.parent / "dataset/processed/master_dataset.csv"
    
    if not master_path.exists():
        print(f"✗ Master dataset not found: {master_path}")
        return pd.DataFrame()
    
    print(f"Loading master dataset from {master_path}...")
    df = pd.read_csv(master_path)
    print(f"✓ Loaded master dataset with {len(df)} rows and {len(df.columns)} columns")
    
    return df


def augment_dataset(master_df: pd.DataFrame, new_features_df: pd.DataFrame) -> pd.DataFrame:
    """Augment the master dataset with new phishing URLs"""
    print(f"\nAugmenting dataset...")
    print(f"  Original dataset: {len(master_df)} rows")
    print(f"  New phishing URLs: {len(new_features_df)} rows")
    
    # Check if columns match
    master_cols = set(master_df.columns)
    new_cols = set(new_features_df.columns)
    
    missing_in_new = master_cols - new_cols
    missing_in_master = new_cols - master_cols
    
    if missing_in_new:
        print(f"  ⚠ Columns in master but not in new data: {missing_in_new}")
        # Add missing columns with default values
        for col in missing_in_new:
            new_features_df[col] = 0
    
    if missing_in_master:
        print(f"  ⚠ Columns in new data but not in master: {missing_in_master}")
        # Remove extra columns from new data
        new_features_df = new_features_df.drop(columns=list(missing_in_master))
    
    # Ensure same column order
    new_features_df = new_features_df[master_df.columns]
    
    # Concatenate datasets
    augmented_df = pd.concat([master_df, new_features_df], ignore_index=True)
    
    print(f"✓ Augmented dataset: {len(augmented_df)} rows")
    
    return augmented_df


def save_augmented_dataset(df: pd.DataFrame, output_path: str = "dataset/processed/augmented_master_dataset.csv"):
    """Save the augmented dataset"""
    output_file = Path(__file__).parent.parent.parent / output_path
    
    # Create directory if it doesn't exist
    output_file.parent.mkdir(parents=True, exist_ok=True)
    
    df.to_csv(output_file, index=False)
    print(f"✓ Saved augmented dataset to {output_file}")


def main():
    """Main execution"""
    print("="*60)
    print("TRAINING DATASET AUGMENTATION")
    print("="*60)
    
    # Load real phishing URLs
    real_urls = load_real_phishing_urls()
    if not real_urls:
        print("\n✗ No real phishing URLs available")
        return
    
    # Extract features for real phishing URLs
    new_features_df = extract_features_for_urls(real_urls)
    if new_features_df.empty:
        print("\n✗ Failed to extract features")
        return
    
    # Load master dataset
    master_df = load_master_dataset()
    if master_df.empty:
        print("\n✗ Failed to load master dataset")
        return
    
    # Augment dataset
    augmented_df = augment_dataset(master_df, new_features_df)
    
    # Save augmented dataset
    save_augmented_dataset(augmented_df)
    
    print("\n" + "="*60)
    print("AUGMENTATION COMPLETE")
    print("="*60)
    print(f"Original dataset size: {len(master_df)}")
    print(f"Added phishing URLs: {len(new_features_df)}")
    print(f"Augmented dataset size: {len(augmented_df)}")
    print(f"Increase: {len(augmented_df) - len(master_df)} ({(len(augmented_df) - len(master_df))/len(master_df)*100:.1f}%)")
    print("="*60)


if __name__ == "__main__":
    main()
