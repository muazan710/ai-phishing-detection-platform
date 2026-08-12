import mlflow
import os

os.environ['MLFLOW_ALLOW_FILE_STORE'] = 'true'

mlflow.set_tracking_uri("sqlite:///mlflow.db")

# Get the experiment by name
experiment = mlflow.get_experiment_by_name("phishing_detection_phase2")
if experiment:
    runs = mlflow.search_runs(experiment_ids=[experiment.experiment_id])
    print(f'Total runs: {len(runs)}')
    print("\nRun List:")
    for r in runs[['run_id', 'status']].values:
        print(f"{r[0][:8]}... - {r[1]}")
else:
    print("Experiment not found")
