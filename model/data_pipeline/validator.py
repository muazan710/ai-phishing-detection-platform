from urllib.parse import urlparse

import pandas as pd


class DatasetValidator:

    def __init__(self, dataframe):
        self.df = dataframe.copy()

    def check_missing_values(self):

        missing = self.df.isnull().sum()

        missing = missing[missing > 0].sort_values(ascending=False)

        print("\n========== Missing Values ==========")

        if missing.empty:
            print("No missing values.")
        else:
            print(missing)

    def check_duplicate_urls(self):

        if "url" not in self.df.columns:
            print("\nURL column not found.")
            return

        duplicates = self.df["url"].duplicated().sum()

        print("\n========== Duplicate URLs ==========")
        print(f"Duplicate URLs : {duplicates}")

    def check_duplicate_columns(self):

        duplicated = self.df.columns[self.df.columns.duplicated()]

        print("\n========== Duplicate Columns ==========")

        if len(duplicated) == 0:
            print("No duplicate column names.")
        else:
            print(list(duplicated))

    def check_labels(self):

        print("\n========== Labels ==========")

        if "label" not in self.df.columns:
            print("Label column missing.")
            return

        print(self.df["label"].value_counts())

    def check_empty_urls(self):

        print("\n========== Empty URLs ==========")

        empty = self.df["url"].isna().sum()

        print(f"Missing URLs : {empty}")

    def check_invalid_urls(self):

        print("\n========== Invalid URLs ==========")

        invalid = 0

        for url in self.df["url"].dropna():

            parsed = urlparse(str(url))

            if not parsed.scheme or not parsed.netloc:
                invalid += 1

        print(f"Invalid URLs : {invalid}")

    def dataset_info(self):

        print("\n========== Dataset ==========")

        print(f"Rows : {len(self.df)}")

        print(f"Columns : {len(self.df.columns)}")

        print(f"Memory : {round(self.df.memory_usage(deep=True).sum()/1024/1024,2)} MB")

    def validate(self):

        self.dataset_info()

        self.check_missing_values()

        self.check_duplicate_urls()

        self.check_duplicate_columns()

        self.check_empty_urls()

        self.check_invalid_urls()

        self.check_labels()

        print("\nValidation Finished Successfully.")