import time

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)


class MetricsCalculator:

    @staticmethod
    def evaluate(y_true, predictions, probabilities, training_time):

        return {
            "Accuracy": accuracy_score(y_true, predictions),
            "Precision": precision_score(y_true, predictions),
            "Recall": recall_score(y_true, predictions),
            "F1": f1_score(y_true, predictions),
            "ROC_AUC": roc_auc_score(y_true, probabilities),
            "Training_Time": training_time,
        }