from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent

DATASET_DIR = BASE_DIR / "dataset"

RAW_DATA = DATASET_DIR / "raw"

PROCESSED_DATA = DATASET_DIR / "processed"

REPORT_DIR = DATASET_DIR / "reports"

MODEL_DIR = BASE_DIR / "backend" / "models"

RANDOM_STATE = 42

TEST_SIZE = 0.2

VALIDATION_SIZE = 0.1