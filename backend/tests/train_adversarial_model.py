"""
Adversarial Model Training

Trains a model on the augmented dataset containing real phishing URLs
from OpenPhish to improve adversarial robustness.
"""

import sys
import json
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))


def load_augmented_dataset(path: str = "dataset/processed/augmented_master_dataset.csv") -> pd.DataFrame:
    """Load the augmented dataset"""
    dataset_path = Path(__file__).parent.parent.parent / path
    
    if not dataset_path.exists():
        print(f"✗ Augmented dataset not found: {path}")
        return pd.DataFrame()
    
    print(f"Loading augmented dataset from {dataset_path}...")
    df = pd.read_csv(dataset_path)
    print(f"✓ Loaded dataset with {len(df)} rows and {len(df.columns)} columns")
    
    return df


def get_feature_columns(df: pd.DataFrame) -> list:
    """Get feature columns from the model's feature order"""
    # Load the model's expected feature order
    model_dir = Path(__file__).parent.parent.parent / "model"
    feature_order_path = model_dir / "feature_order.json"
    
    if feature_order_path.exists():
        with open(feature_order_path) as f:
            feature_order_data = json.load(f)
            feature_cols = feature_order_data["feature_order"]
            print(f"✓ Using model's expected feature order: {len(feature_cols)} features")
            
            # Verify all features exist in dataset
            missing_features = [f for f in feature_cols if f not in df.columns]
            if missing_features:
                print(f"⚠ Missing features in dataset: {missing_features}")
                # Add missing features with default values
                for feat in missing_features:
                    df[feat] = 0
            
            return feature_cols
    else:
        # Fallback: exclude url and label, only numeric columns
        feature_cols = [col for col in df.columns if col not in ['url', 'label']]
        # Filter to only numeric columns
        numeric_cols = df[feature_cols].select_dtypes(include=[np.number]).columns.tolist()
        print(f"✓ Found {len(numeric_cols)} numeric feature columns")
        return numeric_cols


def train_adversarial_model(df: pd.DataFrame, feature_cols: list):
    """Train model on augmented dataset"""
    print("\n" + "="*60)
    print("TRAINING ADVERSARIAL MODEL")
    print("="*60)
    
    # Prepare data
    X = df[feature_cols].fillna(0)
    y = df['label']
    
    print(f"Total samples: {len(X)}")
    print(f"Label distribution: {np.bincount(y)}")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    
    print(f"Train samples: {len(X_train)}")
    print(f"Test samples: {len(X_test)}")
    
    # Train model
    print("\nTraining RandomForestClassifier...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1
    )
    
    model.fit(X_train, y_train)
    print("✓ Model training complete")
    
    # Evaluate
    print("\n" + "="*60)
    print("MODEL EVALUATION")
    print("="*60)
    
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"\nAccuracy: {accuracy:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))
    
    print("\nConfusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(cm)
    
    # Feature importance
    feature_importance = dict(zip(feature_cols, model.feature_importances_))
    sorted_importance = sorted(feature_importance.items(), key=lambda x: x[1], reverse=True)
    
    print("\nTop 10 Most Important Features:")
    for feature, importance in sorted_importance[:10]:
        print(f"  {feature}: {importance:.4f}")
    
    return model, accuracy


def save_model(model, feature_cols: list, accuracy: float):
    """Save the trained model"""
    model_dir = Path(__file__).parent.parent.parent / "model"
    model_dir.mkdir(parents=True, exist_ok=True)
    
    # Save model
    model_path = model_dir / "adversarial_model.joblib"
    joblib.dump(model, model_path)
    print(f"✓ Saved model to {model_path}")
    
    # Save feature order
    feature_order_path = model_dir / "adversarial_feature_order.json"
    with open(feature_order_path, 'w') as f:
        json.dump({"feature_order": feature_cols}, f, indent=2)
    print(f"✓ Saved feature order to {feature_order_path}")
    
    # Save metadata
    metadata = {
        'model_type': 'RandomForestClassifier',
        'model_params': {
            'n_estimators': 100,
            'max_depth': 20,
            'min_samples_split': 2,
            'min_samples_leaf': 1,
            'random_state': 42,
            'n_jobs': -1
        },
        'sklearn_version': '1.9.0',
        'training_date': str(Path(__file__).stat().st_mtime),
        'features': feature_cols,
        'n_features': len(feature_cols),
        'target_column': 'label',
        'test_accuracy': accuracy,
        'training_type': 'adversarial_augmented',
        'dataset': 'augmented_master_dataset.csv'
    }
    
    metadata_path = model_dir / "adversarial_model_metadata.json"
    with open(metadata_path, 'w') as f:
        json.dump(metadata, f, indent=2)
    print(f"✓ Saved metadata to {metadata_path}")


def main():
    """Main execution"""
    print("="*60)
    print("ADVERSARIAL MODEL TRAINING")
    print("="*60)
    
    # Load augmented dataset
    df = load_augmented_dataset()
    if df.empty:
        print("\n✗ Failed to load augmented dataset")
        return
    
    # Get feature columns
    feature_cols = get_feature_columns(df)
    if not feature_cols:
        print("\n✗ No feature columns found")
        return
    
    # Train model
    model, accuracy = train_adversarial_model(df, feature_cols)
    
    # Save model
    save_model(model, feature_cols, accuracy)
    
    print("\n" + "="*60)
    print("ADVERSARIAL TRAINING COMPLETE")
    print("="*60)
    print(f"Test Accuracy: {accuracy:.4f}")
    print(f"Model saved to model/adversarial_model.joblib")
    print("="*60)


if __name__ == "__main__":
    main()
