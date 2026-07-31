from data_pipeline.loader import load_master_dataset

from data_pipeline.validator import DatasetValidator

df = load_master_dataset()

validator = DatasetValidator(df)

validator.validate()