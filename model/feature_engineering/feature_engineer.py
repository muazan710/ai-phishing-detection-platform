from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.impute import SimpleImputer
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_selection import VarianceThreshold


class FeatureEngineer:
    """Feature engineering pipeline for phishing URL dataset"""
    
    def __init__(self, dataframe):
        """Initialize with dataset"""
        self.df = dataframe.copy()
        self.label_encoder = LabelEncoder()
        self.imputer = SimpleImputer(strategy="median")
        
    def remove_duplicate_columns(self):
        """Remove duplicate columns from dataset"""
        self.df = self.df.loc[:, ~self.df.columns.duplicated()]
        print(f"Columns after removing duplicates: {len(self.df.columns)}")
        
    def remove_constant_columns(self):
        """Remove columns with constant values"""
        constant = []
        for col in self.df.columns:
            if self.df[col].nunique(dropna=False) <= 1:
                constant.append(col)
        
        self.df.drop(columns=constant, inplace=True)
        print(f"Removed Constant Columns: {len(constant)}")
        
    def remove_high_missing(self, threshold=0.80):
        """Remove columns with high percentage of missing values"""
        missing = self.df.isnull().mean()
        drop = missing[missing > threshold].index
        self.df.drop(columns=drop, inplace=True)
        print(f"Removed High Missing Columns: {len(drop)}")
        
    def encode_categories(self):
        """Encode categorical columns to numeric values"""
        object_cols = self.df.select_dtypes(include="object").columns
        
        for col in object_cols:
            if col == "url":
                continue
            self.df[col] = self.df[col].fillna("Unknown")
            self.df[col] = self.label_encoder.fit_transform(
                self.df[col]
            )
        
        print("Categorical Encoding Completed")
        
    def fill_missing(self):
        """Fill missing values in numeric columns with median"""
        numeric = self.df.select_dtypes(include=np.number).columns
        self.df[numeric] = self.imputer.fit_transform(
            self.df[numeric]
        )
        print("Missing Values Filled")
        
    def variance_filter(self):
        """Remove low variance features"""
        numeric = self.df.select_dtypes(include=np.number)
        
        selector = VarianceThreshold()
        selector.fit(numeric)
        
        keep = numeric.columns[selector.get_support()]
        keep = list(keep)
        
        # Always keep URL column if it exists
        if "url" in self.df.columns:
            keep.append("url")
        
        self.df = self.df[keep]
        print(f"Remaining Features: {len(self.df.columns)}")
        
    def save(self, output_dir=None):
        """Save engineered dataset"""
        if output_dir is None:
            output_dir = Path(__file__).resolve().parent.parent / "dataset" / "processed"
        
        output_dir.mkdir(exist_ok=True)
        output_path = output_dir / "engineered_dataset.csv"
        
        self.df.to_csv(output_path, index=False)
        print(f"Dataset saved to: {output_path}")
        
    def run(self):
        """Execute the complete feature engineering pipeline"""
        print("="*50)
        print("Starting Feature Engineering Pipeline")
        print("="*50)
        print(f"Initial shape: {self.df.shape}")
        print("-"*50)
        
        self.remove_duplicate_columns()
        self.remove_constant_columns()
        self.remove_high_missing()
        self.encode_categories()
        self.fill_missing()
        self.variance_filter()
        self.save()
        
        print("-"*50)
        print(f"Final shape: {self.df.shape}")
        print("="*50)
        print("Feature Engineering Completed Successfully!")
        print("="*50)
        
        return self.df


# Example usage
if __name__ == "__main__":
    # Load the master dataset
    try:
        master_path = Path(__file__).resolve().parent.parent / "dataset" / "processed" / "master_dataset.csv"
        df = pd.read_csv(master_path)
        print(f"Loaded dataset with shape: {df.shape}")
        
        # Run feature engineering
        engineer = FeatureEngineer(df)
        engineered_df = engineer.run()
        
        # Print feature info
        print(f"\nFeatures in engineered dataset:")
        print(f"  - Total features: {len(engineered_df.columns)}")
        print(f"  - Columns: {list(engineered_df.columns)}")
        print(f"  - Label distribution: {engineered_df['label'].value_counts().to_dict()}")
        
    except FileNotFoundError:
        print("Error: master_dataset.csv not found. Please run merge_datasets.py first.")
    except Exception as e:
        print(f"Error: {e}")