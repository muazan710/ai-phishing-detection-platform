from sklearn.model_selection import StratifiedKFold
from sklearn.model_selection import cross_val_score

import numpy as np


class CrossValidator:

    def __init__(self, model):

        self.model = model

    def validate(
        self,
        X,
        y,
    ):

        cv = StratifiedKFold(
            n_splits=5,
            shuffle=True,
            random_state=42,
        )

        scores = cross_val_score(
            estimator=self.model,
            X=X,
            y=y,
            cv=cv,
            scoring="f1",
            n_jobs=-1,
        )

        return {
            "CV Mean": np.mean(scores),
            "CV Std": np.std(scores),
        }