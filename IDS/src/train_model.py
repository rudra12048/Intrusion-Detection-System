import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, accuracy_score
import joblib
import os

def train_ids_model(data_path='data/network_traffic.csv', model_dir='models'):
    """
    Trains a Random Forest model for Intrusion Detection.
    """
    print("Loading data...")
    df = pd.read_csv(data_path)
    
    # Preprocessing
    categorical_cols = ['protocol_type', 'service', 'flag']
    encoders = {}
    
    for col in categorical_cols:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        encoders[col] = le
        
    # Split features and target
    X = df.drop('label', axis=1)
    y = df['label'].apply(lambda x: 1 if x == 'intrusion' else 0)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print(f"Training on {len(X_train)} samples, testing on {len(X_test)} samples...")
    
    # Train model
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)
    
    # Evaluate
    y_pred = clf.predict(X_test)
    print("Evaluation Report:")
    print(classification_report(y_test, y_pred))
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    
    # Save model and encoders
    os.makedirs(model_dir, exist_ok=True)
    joblib.dump(clf, os.path.join(model_dir, 'ids_model.joblib'))
    joblib.dump(encoders, os.path.join(model_dir, 'encoders.joblib'))
    print(f"Model and encoders saved to {model_dir}")

if __name__ == "__main__":
    train_ids_model()
