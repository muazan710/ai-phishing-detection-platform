import os
import logging
from pathlib import Path

import pandas as pd

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

# Define directory paths
BASE_DIR = Path(__file__).resolve().parent.parent

RAW_DIR = BASE_DIR / "dataset" / "raw"
PROCESSED_DIR = BASE_DIR / "dataset" / "processed"
REPORT_DIR = BASE_DIR / "dataset" / "reports"

# Create directories if they don't exist
PROCESSED_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

# List of dataset files to merge
DATASETS = [
    "final_dataset.csv",
    "phishing_features.csv",
    "PhiUSIIL_Phishing_URL_Dataset.csv",
    "url_features_extracted1.csv",
]

def standardize(df):
    """Standardize column names across datasets"""
    rename = {}
    
    if "URL" in df.columns:
        rename["URL"] = "url"
    
    if "ClassLabel" in df.columns:
        rename["ClassLabel"] = "label"
    
    df = df.rename(columns=rename)
    return df

def clean_labels(df):
    """Clean and standardize label column"""
    if "label" not in df.columns:
        return df
    
    df["label"] = (
        pd.to_numeric(df["label"], errors="coerce")
        .fillna(0)
        .astype(int)
    )
    
    return df

def main():
    """Main function to merge all datasets"""
    logging.info("Starting dataset merge process...")
    
    # Load all datasets
    frames = []
    for file in DATASETS:
        path = RAW_DIR / file
        logging.info(f"Loading {file}")
        
        try:
            df = pd.read_csv(path)
            logging.info(f"  - Loaded {len(df)} rows")
            
            # Standardize and clean
            df = standardize(df)
            df = clean_labels(df)
            
            frames.append(df)
        except FileNotFoundError:
            logging.error(f"  - File not found: {path}")
        except Exception as e:
            logging.error(f"  - Error loading {file}: {e}")
    
    if not frames:
        logging.error("No datasets were loaded successfully!")
        return
    
    # Merge all datasets
    logging.info("Merging datasets...")
    master = pd.concat(frames, ignore_index=True)
    logging.info(f"Rows before duplicate removal: {len(master)}")
    
    # Remove duplicates based on URL
    master = master.drop_duplicates(subset=["url"])
    logging.info(f"Rows after duplicate removal: {len(master)}")
    
    # Generate missing values report
    missing = master.isnull().sum()
    missing.to_csv(REPORT_DIR / "missing_report.csv")
    logging.info(f"Missing values report saved to {REPORT_DIR / 'missing_report.csv'}")
    
    # Generate dataset statistics
    stats = pd.DataFrame({
        "rows": [len(master)],
        "columns": [len(master.columns)],
        "phishing": [(master["label"] == 1).sum()],
        "legitimate": [(master["label"] == 0).sum()],
    })
    stats.to_csv(REPORT_DIR / "dataset_statistics.csv", index=False)
    logging.info(f"Dataset statistics saved to {REPORT_DIR / 'dataset_statistics.csv'}")
    
    # Save merged dataset
    output_path = PROCESSED_DIR / "master_dataset.csv"
    master.to_csv(output_path, index=False)
    logging.info(f"Master dataset saved to {output_path}")
    
    # Print success message
    print("\n" + "="*50)
    print("MASTER DATASET CREATED SUCCESSFULLY!")
    print("="*50)
    print(f"Shape: {master.shape}")
    print(f"Columns: {list(master.columns)}")
    print(f"Classes: {master['label'].value_counts().to_dict()}")
    print("="*50)

if __name__ == "__main__":
    main()