import re
import json
import time
import numpy as np
from dataclasses import dataclass
from typing import List, Dict, Any

from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

# =========================
# Log Sample Format
# =========================


@dataclass
class LogEntry:
    timestamp: float
    message: str
    level: str


# =========================
# Anomaly Detection Engine
# =========================


class LogAnomalyDetector:

    def __init__(self):
        self.vectorizer = TfidfVectorizer(max_features=500)
        self.model = IsolationForest(
            n_estimators=100, contamination=0.1, random_state=42
        )
        self.trained = False

    # -------------------------
    # Train model on logs
    # -------------------------
    def train(self, logs: List[LogEntry]):

        messages = [log.message for log in logs]

        X = self.vectorizer.fit_transform(messages)

        self.model.fit(X)

        self.trained = True
        print("[✔] Model trained on log dataset")

    # -------------------------
    # Predict anomaly score
    # -------------------------
    def predict(self, logs: List[LogEntry]) -> List[Dict[str, Any]]:

        if not self.trained:
            raise Exception("Model not trained yet")

        messages = [log.message for log in logs]
        X = self.vectorizer.transform(messages)

        scores = self.model.decision_function(X)
        predictions = self.model.predict(X)

        results = []

        for i, log in enumerate(logs):

            anomaly_score = float(-scores[i])  # higher = more anomalous
            is_anomaly = predictions[i] == -1

            results.append(
                {
                    "timestamp": log.timestamp,
                    "message": log.message,
                    "level": log.level,
                    "anomaly_score": round(anomaly_score, 4),
                    "is_anomaly": is_anomaly,
                }
            )

        return results


# =========================
# Log Parser
# =========================


class LogParser:

    def parse(self, raw_logs: List[str]) -> List[LogEntry]:

        parsed = []

        for line in raw_logs:

            try:
                data = json.loads(line)
                parsed.append(
                    LogEntry(
                        timestamp=data.get("timestamp", time.time()),
                        message=data.get("message", ""),
                        level=data.get("level", "INFO"),
                    )
                )

            except json.JSONDecodeError:
                # fallback for plain text logs
                parsed.append(
                    LogEntry(timestamp=time.time(), message=line, level="UNKNOWN")
                )

        return parsed


# =========================
# Alert System
# =========================


class AlertSystem:

    def generate_alerts(self, results: List[Dict[str, Any]]):

        alerts = []

        for r in results:
            if r["is_anomaly"]:

                severity = "HIGH" if r["anomaly_score"] > 0.7 else "MEDIUM"

                alerts.append(
                    {
                        "alert": "LOG_ANOMALY_DETECTED",
                        "severity": severity,
                        "message": r["message"],
                        "score": r["anomaly_score"],
                        "timestamp": r["timestamp"],
                    }
                )

        return alerts


# =========================
# Demo Dataset Generator
# =========================


def generate_logs():

    normal_logs = [
        '{"timestamp": 1710000000, "message": "user login success", "level": "INFO"}',
        '{"timestamp": 1710000001, "message": "file uploaded successfully", "level": "INFO"}',
        '{"timestamp": 1710000002, "message": "database query executed", "level": "INFO"}',
        '{"timestamp": 1710000003, "message": "payment processed", "level": "INFO"}',
    ]

    anomaly_logs = [
        '{"timestamp": 1710000100, "message": "DROP TABLE users", "level": "CRITICAL"}',
        '{"timestamp": 1710000101, "message": "unauthorized root access detected", "level": "ALERT"}',
        '{"timestamp": 1710000102, "message": "rm -rf / attempted", "level": "CRITICAL"}',
    ]

    return normal_logs, anomaly_logs


# =========================
# MAIN PIPELINE
# =========================

if __name__ == "__main__":

    parser = LogParser()
    detector = LogAnomalyDetector()
    alert_system = AlertSystem()

    normal_raw, anomaly_raw = generate_logs()

    # Step 1: Parse logs
    normal_logs = parser.parse(normal_raw)
    test_logs = parser.parse(anomaly_raw)

    # Step 2: Train model only on normal logs
    detector.train(normal_logs)

    # Step 3: Predict anomalies
    results = detector.predict(test_logs)

    # Step 4: Generate alerts
    alerts = alert_system.generate_alerts(results)

    # Step 5: Output
    print("\n=== DETECTION RESULTS ===")
    print(json.dumps(results, indent=2))

    print("\n=== SECURITY ALERTS ===")
    print(json.dumps(alerts, indent=2))
