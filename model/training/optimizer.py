from sklearn.model_selection import RandomizedSearchCV
from sklearn.model_selection import StratifiedShuffleSplit


class HyperParameterOptimizer:

    def __init__(self, model, param_grid):

        self.model = model

        self.param_grid = param_grid

    def optimize(self, X_train, y_train):

        splitter = StratifiedShuffleSplit(
            n_splits=1,
            test_size=0.70,
            random_state=42,
        )

        train_idx, _ = next(splitter.split(X_train, y_train))

        X_small = X_train.iloc[train_idx]

        y_small = y_train.iloc[train_idx]

        print(f"\nOptimization Dataset Size : {len(X_small):,}")

        search = RandomizedSearchCV(

            estimator=self.model,

            param_distributions=self.param_grid,

            n_iter=15,

            cv=3,

            scoring="f1",

            random_state=42,

            n_jobs=-1,

            verbose=2,

        )

        search.fit(
            X_small,
            y_small,
        )

        return (
            search.best_estimator_,
            search.best_params_,
            search.best_score_,
        )