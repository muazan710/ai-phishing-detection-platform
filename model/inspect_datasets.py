import os
import json
import pandas as pd

DATASET_DIR = "../dataset"

files = [
    "final_dataset.csv",
    "phishing_features.csv",
    "PhiUSIIL_Phishing_URL_Dataset.csv",
    "url_features_extracted1.csv",
]

for file in files:
    path = os.path.join(DATASET_DIR, file)

    print("\n" + "=" * 80)
    print(f"Dataset: {file}")

    df = pd.read_csv(path)

    print(f"Rows: {len(df)}")
    print(f"Columns: {len(df.columns)}")
    print(df.columns.tolist())
    print(df.head(3))

json_path = os.path.join(DATASET_DIR, "ft_dataset (1).json")

with open(json_path, "r", encoding="utf-8") as f:
    data = json.load(f)

print("\n" + "=" * 80)
print("JSON Dataset")
print(type(data))

if isinstance(data, list):
    print("Records:", len(data))
    print(data[0])
elif isinstance(data, dict):
    print(data.keys())