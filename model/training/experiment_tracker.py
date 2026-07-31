import json
from pathlib import Path
from datetime import datetime


class ExperimentTracker:

    def __init__(self):

        self.save_dir = Path("../dataset/reports/experiments")

        self.save_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

    def save(
        self,
        model_name,
        metrics,
    ):

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        filename = (
            f"{model_name.lower().replace(' ','_')}_{timestamp}.json"
        )

        with open(
            self.save_dir / filename,
            "w",
        ) as file:

            json.dump(
                metrics,
                file,
                indent=4,
            )

        print(
            f"Experiment Saved : {filename}"
        )