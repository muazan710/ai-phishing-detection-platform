import pandas as pd

from config.settings import PROCESSED_DATA

def load_master_dataset():
    """Load the master dataset with low_memory=False to avoid Dtype warnings"""
    path = PROCESSED_DATA / "master_dataset.csv"
    return pd.read_csv(path, low_memory=False)

def load_engineered_dataset():
    """Load the engineered dataset"""
    path = PROCESSED_DATA / "engineered_dataset.csv"
    return pd.read_csv(path, low_memory=False)

# Example usage
if __name__ == "__main__":
    try:
        # Test loading datasets
        print("Loading master dataset...")
        master_df = load_master_dataset()
        print(f"Master dataset shape: {master_df.shape}")
        
        print("\nLoading engineered dataset...")
        engineered_df = load_engineered_dataset()
        print(f"Engineered dataset shape: {engineered_df.shape}")
        
    except FileNotFoundError as e:
        print(f"Error: {e}")
        print("Please ensure the dataset files exist in the processed directory.")
    except Exception as e:
        print(f"Error loading dataset: {e}")