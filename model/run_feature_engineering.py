from data_pipeline.loader import load_master_dataset

from feature_engineering.feature_engineer import FeatureEngineer

df = load_master_dataset()

engineer = FeatureEngineer(df)

engineer.run()