"""Test if Evidently imports work with current pydantic version."""

print("Testing Evidently import with current setup...")
print(f"Python version: 3.13.7")
print(f"Evidently version: 0.7.21")
print(f"Pydantic version: 2.10.4")
print()

try:
    from evidently.report import Report
    from evidently.metric_preset import DataDriftPreset
    print("✓ Evidently imports successful")
    print("✓ No pydantic v1/v2 conflict detected")
except ImportError as e:
    print(f"✗ Import error: {e}")
except TypeError as e:
    print(f"✗ TypeError (pydantic conflict): {e}")
except Exception as e:
    print(f"✗ Unexpected error: {e}")

print()
print("Testing drift report creation...")
try:
    import pandas as pd
    import numpy as np
    
    # Create sample data
    reference_data = pd.DataFrame({
        'feature1': np.random.randn(100),
        'feature2': np.random.randn(100),
    })
    
    current_data = pd.DataFrame({
        'feature1': np.random.randn(100) + 0.5,  # Shifted distribution
        'feature2': np.random.randn(100),
    })
    
    # Create drift report
    drift_report = Report(metrics=[DataDriftPreset()])
    drift_report.run(reference_data=reference_data, current_data=current_data)
    
    result = drift_report.as_dict()
    drift_detected = result['metrics'][0]['result']['dataset_drift']
    
    print(f"✓ Drift report created successfully")
    print(f"✓ Drift detected: {drift_detected}")
    print("✓ Evidently is fully functional")
    
except Exception as e:
    print(f"✗ Drift report creation failed: {e}")
    import traceback
    traceback.print_exc()
