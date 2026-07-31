from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

from config.settings import PROCESSED_DATA


class DatasetSplitter:

    def __init__(self):

        self.dataset_path = PROCESSED_DATA / "engineered_dataset.csv"

    def split(self):

        print("=" * 60)
        print("Loading Engineered Dataset")
        print("=" * 60)

        df = pd.read_csv(self.dataset_path, low_memory=False)

        print(f"Dataset Shape : {df.shape}")

        if "label" not in df.columns:
            raise ValueError("label column not found.")

        if "url" in df.columns:
            X = df.drop(columns=["label", "url"])
        else:
            X = df.drop(columns=["label"])

        y = df["label"]

        print("\nCreating Train/Test Split...")

        X_train, X_temp, y_train, y_temp = train_test_split(
            X,
            y,
            test_size=0.30,
            random_state=42,
            stratify=y,
        )

        X_valid, X_test, y_valid, y_test = train_test_split(
            X_temp,
            y_temp,
            test_size=0.50,
            random_state=42,
            stratify=y_temp,
        )

        output = PROCESSED_DATA

        X_train.to_csv(output / "X_train.csv", index=False)
        X_valid.to_csv(output / "X_valid.csv", index=False)
        X_test.to_csv(output / "X_test.csv", index=False)

        y_train.to_csv(output / "y_train.csv", index=False)
        y_valid.to_csv(output / "y_valid.csv", index=False)
        y_test.to_csv(output / "y_test.csv", index=False)

        print("\nDataset Split Completed Successfully")

        print(f"Train : {len(X_train)}")
        print(f"Validation : {len(X_valid)}")
        print(f"Test : {len(X_test)}")

        return (
            X_train,
            X_valid,
            X_test,
            y_train,
            y_valid,
            y_test,
        )