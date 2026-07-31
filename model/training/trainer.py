import time
from pathlib import Path

import pandas as pd

from sklearn.metrics import (
    confusion_matrix,
)

from config.settings import PROCESSED_DATA

from training.models import (
    MODELS,
    PARAMETER_GRIDS,
)

from training.metrics import MetricsCalculator

from training.model_registry import ModelRegistry

from training.optimizer import HyperParameterOptimizer

from training.cross_validator import CrossValidator

from training.experiment_tracker import ExperimentTracker

from training.model_metadata import ModelMetadata


class ModelTrainer:

    # Define which models to optimize
    OPTIMIZE_MODELS = {
        "Random Forest",
        "Extra Trees",
        "XGBoost",
    }

    def __init__(self):

        self.dataset = PROCESSED_DATA

        self.registry = ModelRegistry()
        
        self.tracker = ExperimentTracker()
        
        self.metadata = ModelMetadata()

        self.results = []

    def load_data(self):

        X_train = pd.read_csv(
            self.dataset / "X_train.csv"
        )

        X_valid = pd.read_csv(
            self.dataset / "X_valid.csv"
        )

        y_train = pd.read_csv(
            self.dataset / "y_train.csv"
        ).squeeze()

        y_valid = pd.read_csv(
            self.dataset / "y_valid.csv"
        ).squeeze()

        return X_train, X_valid, y_train, y_valid

    def optimize_model(
        self,
        model_name,
        model,
        X_train,
        y_train,
    ):
        """Optimize hyperparameters for selected models"""
        if model_name not in self.OPTIMIZE_MODELS:
            return model, None, None

        print("\n" + "=" * 70)
        print(f"Hyperparameter Optimization : {model_name}")
        print("=" * 70)

        optimizer = HyperParameterOptimizer(
            model,
            PARAMETER_GRIDS[model_name],
        )

        model, params, score = optimizer.optimize(
            X_train,
            y_train,
        )

        print("\nBest Parameters")
        print(params)
        print(f"Best CV Score : {score:.4f}")

        return model, params, score

    def cross_validate_model(
        self,
        model,
        X_train,
        y_train,
    ):
        """Perform cross-validation on trained model"""
        validator = CrossValidator(model)

        results = validator.validate(
            X_train,
            y_train,
        )

        print(
            f"Cross Validation Mean : {results['CV Mean']:.4f}"
        )
        print(
            f"Cross Validation Std : {results['CV Std']:.5f}"
        )

        return results

    def train_all(self):

        X_train, X_valid, y_train, y_valid = self.load_data()

        print("=" * 80)
        print("Enterprise AI Model Benchmark")
        print("=" * 80)

        for name, model in MODELS.items():

            print(f"\nTraining : {name}")

            # Step 1: Optimize hyperparameters
            model, params, cv_score = self.optimize_model(
                name,
                model,
                X_train,
                y_train,
            )

            start = time.time()

            model.fit(
                X_train,
                y_train,
            )

            train_time = round(
                time.time() - start,
                2,
            )

            predictions = model.predict(
                X_valid
            )

            probabilities = model.predict_proba(
                X_valid
            )[:, 1]

            metrics = MetricsCalculator.evaluate(
                y_valid,
                predictions,
                probabilities,
                train_time,
            )

            metrics["Model"] = name

            # Step 2: Perform cross-validation
            cv_results = self.cross_validate_model(
                model,
                X_train,
                y_train,
            )
            
            metrics.update(cv_results)

            # Step 3: Save best parameters
            metrics["Best_Params"] = (
                str(params)
                if params
                else "Default"
            )

            self.results.append(metrics)

            # Save model to registry
            self.registry.save_model(
                model,
                name,
                metrics,
            )
            
            # Track experiment
            self.tracker.save(
                name,
                metrics,
            )
            
            # Save model metadata
            self.metadata.save(
                model_name=name,
                metrics=metrics,
                parameters=params,
                dataset_rows=len(X_train),
                feature_count=X_train.shape[1],
            )

            print(f"Accuracy : {metrics['Accuracy']:.4f}")
            print(f"F1       : {metrics['F1']:.4f}")
            print(f"ROC AUC  : {metrics['ROC_AUC']:.4f}")
            print(f"Time     : {train_time} sec")

            print("\nConfusion Matrix")

            print(
                confusion_matrix(
                    y_valid,
                    predictions,
                )
            )

        self.generate_report()

    def generate_report(self):

        report = pd.DataFrame(
            self.results
        )

        report = report.sort_values(
            "ROC_AUC",
            ascending=False,
        )

        report_path = (
            self.dataset.parent
            / "reports"
            / "model_comparison.csv"
        )

        report.to_csv(
            report_path,
            index=False,
        )

        print("\n")
        print("=" * 80)
        print("FINAL LEADERBOARD")
        print("=" * 80)

        # Prepare display columns
        display_columns = [
            "Model",
            "Accuracy",
            "Precision",
            "Recall",
            "F1",
            "ROC_AUC",
            "Training_Time",
        ]
        
        # Add CV columns if they exist
        if "CV Mean" in report.columns:
            display_columns.append("CV Mean")
        if "CV Std" in report.columns:
            display_columns.append("CV Std")
        
        # Add Best Parameters if it exists
        if "Best_Params" in report.columns:
            display_columns.append("Best_Params")

        print(
            report[display_columns]
        )

        winner = report.iloc[0]

        print("\n")
        print("=" * 80)
        print("PRODUCTION RECOMMENDATION")
        print("=" * 80)

        print(f"Winner : {winner['Model']}")

        print(
            f"ROC AUC : {winner['ROC_AUC']:.4f}"
        )

        print(
            f"F1 Score : {winner['F1']:.4f}"
        )

        print(
            f"Accuracy : {winner['Accuracy']:.4f}"
        )

        if "CV Mean" in winner:
            print(
                f"CV Mean : {winner['CV Mean']:.4f}"
            )
            print(
                f"CV Std : {winner['CV Std']:.5f}"
            )

        if "Best_Params" in winner:
            print(
                f"Best Parameters : {winner['Best_Params']}"
            )

        print("\nRecommended for Production Deployment.")


# Example usage
if __name__ == "__main__":
    trainer = ModelTrainer()
    trainer.train_all()