"""
================================================================================
Project : Threat Classifier LLM Simulator
File    : project_22_threat_classifier_llm.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
Lightweight LLM-style Threat Classification Engine that simulates:

- Natural language threat understanding (LLM-like behavior)
- Security event classification
- Risk scoring (0–100)
- MITRE-style tagging (simulated)
- Incident summarization
- Real-time classification API

NOTE:
This is NOT a real LLM. It is a deterministic + heuristic simulator
that mimics how a SOC LLM classifier would behave.

================================================================================
"""

from __future__ import annotations

import time
import json
import random
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from collections import deque

try:
    from colorama import Fore, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = ""

    Fore = Dummy()


# =============================================================================
# CONFIG
# =============================================================================

PORT = 8110
MAX_HISTORY = 500

# =============================================================================
# KNOWLEDGE BASE (SIMULATED LLM INTENT MAP)
# =============================================================================

THREAT_KNOWLEDGE = {
    "sql injection": {"score": 85, "tactic": "Initial Access"},
    "brute force": {"score": 80, "tactic": "Credential Access"},
    "port scan": {"score": 70, "tactic": "Discovery"},
    "malware": {"score": 90, "tactic": "Execution"},
    "ransomware": {"score": 95, "tactic": "Impact"},
    "phishing": {"score": 75, "tactic": "Initial Access"},
    "ddos": {"score": 88, "tactic": "Denial of Service"},
    "unauthorized access": {"score": 82, "tactic": "Privilege Escalation"},
}

# =============================================================================
# MEMORY STORE
# =============================================================================


class MemoryStore:
    def __init__(self):
        self.data = deque(maxlen=MAX_HISTORY)

    def add(self, item: dict):
        self.data.append(item)

    def get_all(self):
        return list(self.data)


STORE = MemoryStore()

# =============================================================================
# LLM-STYLE CLASSIFIER ENGINE
# =============================================================================


class ThreatLLMClassifier:

    def classify(self, text: str) -> dict:
        text_l = text.lower()

        best_match = None
        best_score = 10
        best_tactic = "Unknown"

        for key, value in THREAT_KNOWLEDGE.items():
            if key in text_l:
                score = value["score"] + random.randint(-5, 5)

                if score > best_score:
                    best_score = score
                    best_match = key
                    best_tactic = value["tactic"]

        if not best_match:
            # fallback heuristic
            if any(w in text_l for w in ["error", "fail", "timeout"]):
                best_score = 60
                best_tactic = "Anomaly"
            else:
                best_score = 20
                best_tactic = "Benign"

        classification = self._severity(best_score)

        return {
            "input": text,
            "matched_pattern": best_match or "none",
            "risk_score": min(best_score, 100),
            "severity": classification,
            "mitre_tactic": best_tactic,
            "timestamp": datetime.now().isoformat(),
        }

    def _severity(self, score: int) -> str:
        if score >= 90:
            return "CRITICAL"
        elif score >= 75:
            return "HIGH"
        elif score >= 50:
            return "MEDIUM"
        return "LOW"


CLASSIFIER = ThreatLLMClassifier()

# =============================================================================
# SIMULATED STREAM
# =============================================================================

SAMPLES = [
    "Detected SQL injection attempt on login endpoint",
    "Multiple failed login brute force attack",
    "Port scan detected from external IP",
    "Possible ransomware activity spreading",
    "User login successful",
    "API timeout error observed",
    "Unauthorized access attempt blocked",
    "DDoS traffic spike detected",
]


class StreamSimulator:

    def run(self):
        while True:
            text = random.choice(SAMPLES)
            result = CLASSIFIER.classify(text)

            STORE.add(result)

            print(
                Fore.CYAN
                + f"[LLM] {result['severity']} | {text} | SCORE={result['risk_score']}"
            )

            time.sleep(1.5)


# =============================================================================
# API SERVER
# =============================================================================


class Handler(BaseHTTPRequestHandler):

    def _json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/classify":
            text = params.get("text", [""])[0]
            return self._json(CLASSIFIER.classify(text))

        if path == "/history":
            return self._json(STORE.get_all())

        if path == "/health":
            return self._json({"status": "ok", "items": len(STORE.data)})

        self.send_response(404)
        self.end_headers()


class APIServer:

    def start(self):
        server = HTTPServer(("0.0.0.0", PORT), Handler)
        print(Fore.GREEN + f"Threat LLM API running on http://localhost:{PORT}")
        server.serve_forever()


# =============================================================================
# DASHBOARD
# =============================================================================


class Dashboard:

    def render(self):
        while True:
            data = STORE.get_all()[-15:]

            print("\033c", end="")
            print(Fore.GREEN + "=" * 80)
            print(Fore.GREEN + "THREAT CLASSIFIER LLM (SIMULATED)")
            print(Fore.GREEN + "=" * 80)

            for d in data:
                color = Fore.WHITE

                if d["severity"] == "CRITICAL":
                    color = Fore.RED
                elif d["severity"] == "HIGH":
                    color = Fore.MAGENTA
                elif d["severity"] == "MEDIUM":
                    color = Fore.YELLOW

                print(
                    color
                    + f"[{d['severity']}] {d['input']} -> {d['risk_score']} | {d['mitre_tactic']}"
                )

            time.sleep(2)


# =============================================================================
# SERVICE
# =============================================================================


class LLMThreatService:

    def __init__(self):
        self.sim = StreamSimulator()
        self.dashboard = Dashboard()
        self.api = APIServer()

    def start(self):
        print(Fore.GREEN + "Starting Threat Classifier LLM Engine...")

        threading.Thread(target=self.sim.run, daemon=True).start()
        threading.Thread(target=self.dashboard.render, daemon=True).start()
        threading.Thread(target=self.api.start, daemon=True).start()

        while True:
            time.sleep(1)


# =============================================================================
# MAIN
# =============================================================================


def main():
    LLMThreatService().start()


if __name__ == "__main__":
    main()
