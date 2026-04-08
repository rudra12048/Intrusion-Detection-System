# AI-Powered Intrusion Detection System (IDS)

An intelligent network security monitoring system that leverages Machine Learning to detect anomalous patterns and potential intrusions in network traffic.

## 🚀 Overview

This project implements a complete Intrusion Detection System pipeline, from synthetic data generation and model training to real-time simulation and a web-based monitoring dashboard. It uses a **Random Forest Classifier** to analyze network traffic features and flag suspicious activities.

## ✨ Features

- **Synthetic Data Generation**: Custom scripts to generate network traffic data based on the NSL-KDD dataset format.
- **Machine Learning Engine**: A trained Random Forest model that identifies normal vs. malicious traffic with high precision.
- **Real-time Simulation**: A detection engine that simulates live network monitoring and packet analysis.
- **Interactive Dashboard**: A web-based UI built with FastAPI and Vanilla JS to visualize alerts and trigger simulations.
- **Automated Logging**: Detailed JSON logs of all detected security threats.

## 📁 Project Structure

```text
SIH/
├── data/               # Generated datasets (CSV)
├── models/             # Trained models and encoders (joblib)
├── src/                # Source code
│   ├── app.py          # FastAPI Backend
│   ├── detector.py     # Real-time Detection Engine
│   ├── data_generator.py# Synthetic Traffic Generator
│   ├── train_model.py  # ML Training Script
│   └── index.html      # Dashboard UI
├── logs/               # Security alert logs (JSON)
└── requirements.txt    # Python dependencies
```

## 🛠️ Installation

1. **Clone the repository** (or navigate to the project folder).
2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## 🚦 Usage

### 1. Generate Data & Train Model
If you haven't already, generate the training data and train the AI model:
```bash
python src/data_generator.py
python src/train_model.py
```

### 2. Start the Dashboard
Launch the FastAPI server to view the real-time monitoring dashboard:
```bash
python src/app.py
```
Access the dashboard at `http://localhost:8000`.

### 3. Run Simulation
You can trigger a real-time detection simulation either through the dashboard button or by running:
```bash
python src/detector.py
```

## 🧠 How it Works

1. **Feature Extraction**: The system analyzes 41 features of network packets (duration, protocol, service, flags, byte counts, etc.).
2. **Preprocessing**: Categorical data (like `protocol_type`) is encoded using Label Encoders saved during training.
3. **Classification**: The Random Forest model predicts the probability of the packet being an "intrusion".
4. **Alerting**: If the probability exceeds a threshold, an alert is logged and displayed on the dashboard in real-time.

## 🛡️ Security Disclaimer
This project is for educational and simulation purposes. For production environments, it should be integrated with actual packet capture tools (like Scapy or Libpcap) and fine-tuned on real-world network data.
