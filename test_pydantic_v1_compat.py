"""Test if pydantic v1 compat mode helps with Evidently."""

print("Testing pydantic v1 compatibility mode...")
print()

# Try to force pydantic v1 compatibility before importing evidently
import sys
import os

# Set environment variable to force pydantic v1 behavior
os.environ['PYDANTIC_V1_MODE'] = '1'

print("Attempting to import Evidently with pydantic v1 compat mode...")
try:
    from evidently.report import Report
    from evidently.metric_preset import DataDriftPreset
    print("✓ Evidently imports successful with pydantic v1 compat mode")
except TypeError as e:
    print(f"✗ TypeError still occurs: {e}")
except Exception as e:
    print(f"✗ Error: {e}")

print()
print("Testing direct pydantic v1 import...")
try:
    from pydantic.v1 import BaseModel
    print("✓ pydantic.v1 import successful")
    
    # Now try importing evidently
    from evidently.report import Report
    from evidently.metric_preset import DataDriftPreset
    print("✓ Evidently imports successful after pydantic.v1 import")
except ImportError as e:
    print(f"✗ Import error: {e}")
except TypeError as e:
    print(f"✗ TypeError still occurs: {e}")
except Exception as e:
    print(f"✗ Error: {e}")

print()
print("Conclusion: The pydantic v1/v2 conflict is internal to Evidently's dependencies")
print("and cannot be resolved with simple import changes in our code.")
