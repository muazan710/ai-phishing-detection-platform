import json
import platform
import sklearn
from datetime import datetime
from pathlib import Path


class ModelMetadata:

    def __init__(self):

        self.metadata_dir = Path("../backend/models/metadata")

        self.metadata_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

    def save(
        self,
        model_name,
        metrics,
        parameters,
        dataset_rows,
        feature_count,
    ):

        metadata = {

            "model_name": model_name,

            "created_at": datetime.now().isoformat(),

            "dataset_rows": dataset_rows,

            "feature_count": feature_count,

            "python_version": platform.python_version(),

            "sklearn_version": sklearn.__version__,

            "metrics": metrics,

            "hyperparameters": parameters,

        }

        filename = model_name.lower().replace(" ", "_") + ".json"

        with open(
            self.metadata_dir / filename,
            "w",
        ) as file:

            json.dump(
                metadata,
                file,
                indent=4,
            )

        print(f"Metadata Saved : {filename}")