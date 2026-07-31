from pathlib import Path
import json
import joblib


class ModelRegistry:

    def __init__(self):

        self.model_dir = Path("../backend/models")

        self.model_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

    def save_model(
        self,
        model,
        model_name,
        metrics,
    ):

        filename = model_name.lower().replace(" ", "_")

        joblib.dump(
            model,
            self.model_dir / f"{filename}.joblib",
        )

        with open(
            self.model_dir / f"{filename}.json",
            "w",
        ) as file:

            json.dump(
                metrics,
                file,
                indent=4,
            )