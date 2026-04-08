from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import json
import os

try:
    from src.detector import IDSDetector
except ImportError:
    from detector import IDSDetector

import pandas as pd
import uvicorn

app = FastAPI(title="AI-Powered IDS Dashboard")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load detector
detector = IDSDetector()

# Serve static files (HTML)
@app.get("/", response_class=HTMLResponse)
async def get_index():
    index_path = os.path.join(BASE_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="index.html not found")
    with open(index_path, "r", encoding="utf-8") as f:
        return f.read()

@app.get("/api/alerts")
async def get_alerts():
    """
    Returns the latest alerts from the logs.
    """
    alerts_path = os.path.join(BASE_DIR, "logs", "alerts.json")
    if not os.path.exists(alerts_path):
        return []
    with open(alerts_path, "r", encoding="utf-8") as f:
        return json.load(f)

@app.post("/api/simulate")
async def run_simulation(num_samples: int = 20):
    """
    Triggers a new simulation and returns the results.
    """
    try:
        from src.detector import simulate_realtime_detection
    except ImportError:
        from detector import simulate_realtime_detection

    simulate_realtime_detection(num_samples=num_samples)
    return {"status": "success", "message": f"Simulation with {num_samples} samples completed."}

@app.get("/api/stats")
async def get_stats():
    """
    Returns basic statistics about the detections.
    """
    alerts_path = os.path.join(BASE_DIR, "logs", "alerts.json")
    if not os.path.exists(alerts_path):
        return {"total_alerts": 0}
    with open(alerts_path, "r", encoding="utf-8") as f:
        alerts = json.load(f)
    return {
        "total_alerts": len(alerts),
        "last_updated": os.path.getmtime(alerts_path)
    }

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8001)
