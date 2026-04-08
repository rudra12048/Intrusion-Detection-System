import pandas as pd
import numpy as np
import joblib
import time
import os
import json

class IDSDetector:
    def __init__(self, model_path=None, encoders_path=None):
        repository_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        self.model_path = model_path or os.path.join(repository_root, 'models', 'ids_model.joblib')
        self.encoders_path = encoders_path or os.path.join(repository_root, 'models', 'encoders.joblib')

        if not os.path.exists(self.model_path) or not os.path.exists(self.encoders_path):
            raise FileNotFoundError(f"Model or encoders not found. Expected: {self.model_path}, {self.encoders_path}")

        self.model = joblib.load(self.model_path)
        self.encoders = joblib.load(self.encoders_path)
        
    def preprocess_sample(self, sample):
        """
        Preprocesses a single sample of network traffic.
        """
        sample_df = pd.DataFrame([sample])
        for col, le in self.encoders.items():
            # Ensure we always supply numeric values to the model.
            if sample_df[col].iloc[0] not in le.classes_:
                safe_val = le.classes_[0]
                sample_df[col] = le.transform([safe_val])
            else:
                sample_df[col] = le.transform(sample_df[col])
        return sample_df

    def detect(self, sample):
        """
        Detects whether a sample is an intrusion or normal traffic.
        """
        preprocessed = self.preprocess_sample(sample)
        prediction = self.model.predict(preprocessed)[0]
        probability = self.model.predict_proba(preprocessed)[0][1] # Probability of intrusion
        return prediction, probability

def simulate_realtime_detection(num_samples=20):
    """
    Simulates real-time detection by generating samples and running them through the detector.
    """
    try:
        from src.data_generator import generate_synthetic_data
    except ImportError:
        from data_generator import generate_synthetic_data
    import random

    detector = IDSDetector()
    print("Starting real-time monitoring simulation...")
    print("-" * 60)
    
# Generate some fresh test data in a known base path
    repository_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    test_data_path = os.path.join(repository_root, 'data', 'test_traffic.csv')
    test_df = pd.read_csv(test_data_path)
    
    # Shuffle for randomness
    test_df = test_df.sample(frac=1).reset_index(drop=True)
    
    alerts_log = []

    for i in range(num_samples):
        sample = test_df.iloc[i].to_dict()
        actual_label = sample.pop('label')
        
        start_time = time.time()
        prediction, prob = detector.detect(sample)
        latency = (time.time() - start_time) * 1000 # ms
        
        status = "ALERT: INTRUSION DETECTED" if prediction == 1 else "NORMAL"
        print(f"[{time.strftime('%H:%M:%S')}] Packet {i+1:2d} | {status} | Prob: {prob:.4f} | Latency: {latency:.2f}ms")
        
        if prediction == 1:
            alert = {
                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                'sample_id': i + 1,
                'probability': float(prob),
                'details': sample
            }
            alerts_log.append(alert)
        
        time.sleep(0.5) # Simulate delay between packets

    # Save alerts to a log file.
    repository_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    logs_dir = os.path.join(repository_root, 'logs')
    os.makedirs(logs_dir, exist_ok=True)
    alerts_path = os.path.join(logs_dir, 'alerts.json')
    with open(alerts_path, 'w', encoding='utf-8') as f:
        json.dump(alerts_log, f, indent=4)
    print("-" * 60)
    print(f"Simulation finished. {len(alerts_log)} alerts logged to {alerts_path}")

if __name__ == "__main__":
    simulate_realtime_detection()
