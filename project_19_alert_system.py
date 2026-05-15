"""
================================================================================
Project : Intelligent Alert System Core
File    : project_19_alert_system.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
Enterprise-style intelligent alerting system that:

- Consumes events from multiple sources
- Applies rule-based + heuristic alerting
- Supports severity classification
- Deduplicates repeated alerts
- Provides rate-limiting for alert storms
- Sends multi-channel notifications (console/email/webhook simulation)
- Maintains alert history

Designed for:
- SOC alert engines
- DevOps monitoring
- SIEM alert layer
- Incident response automation

================================================================================
"""

from __future__ import annotations

import time
import json
import threading
import random
import hashlib
from datetime import datetime
from collections import deque, defaultdict
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

try:
    from colorama import Fore, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = RESET = ""

    Fore = Dummy()

# =============================================================================
# CONFIG
# =============================================================================

PORT = 8095
MAX_ALERTS = 1000
DUPLICATE_WINDOW_SEC = 60
RATE_LIMIT_PER_MIN = 20

# =============================================================================
# ALERT STORE
# =============================================================================


class AlertStore:
    def __init__(self):
        self.alerts = deque(maxlen=MAX_ALERTS)
        self.lock = threading.Lock()

    def add(self, alert: dict):
        with self.lock:
            self.alerts.append(alert)

    def list(self, severity=None):
        with self.lock:
            if severity:
                return [a for a in self.alerts if a["severity"] == severity]
            return list(self.alerts)


STORE = AlertStore()

# =============================================================================
# EVENT STREAM (SIMULATION INPUT)
# =============================================================================


class EventGenerator:

    SOURCES = ["firewall", "auth", "db", "api", "network"]

    MESSAGES = [
        ("INFO", "User login successful"),
        ("WARNING", "Multiple failed login attempts"),
        ("ERROR", "Database connection timeout"),
        ("CRITICAL", "Possible ransomware detected"),
        ("WARNING", "Port scanning activity detected"),
        ("ERROR", "API authentication failed"),
    ]

    def generate(self):
        level, msg = random.choice(self.MESSAGES)
        return {
            "timestamp": datetime.now().isoformat(),
            "source": random.choice(self.SOURCES),
            "level": level,
            "message": msg,
            "host": f"10.0.0.{random.randint(2, 250)}",
        }


# =============================================================================
# ALERT ENGINE
# =============================================================================


class AlertEngine:

    def __init__(self):
        self.recent_hashes = {}
        self.rate_counter = defaultdict(list)

    def _hash_event(self, event: dict) -> str:
        raw = f"{event['source']}-{event['message']}-{event['host']}"
        return hashlib.md5(raw.encode()).hexdigest()

    def _is_duplicate(self, event_hash: str) -> bool:
        now = time.time()

        if event_hash in self.recent_hashes:
            last_time = self.recent_hashes[event_hash]
            if now - last_time < DUPLICATE_WINDOW_SEC:
                return True

        self.recent_hashes[event_hash] = now
        return False

    def _rate_limited(self, source: str) -> bool:
        now = time.time()
        self.rate_counter[source] = [
            t for t in self.rate_counter[source] if now - t < 60
        ]

        if len(self.rate_counter[source]) >= RATE_LIMIT_PER_MIN:
            return True

        self.rate_counter[source].append(now)
        return False

    def score(self, event: dict) -> int:
        score = 0

        if event["level"] == "INFO":
            score += 10
        elif event["level"] == "WARNING":
            score += 30
        elif event["level"] == "ERROR":
            score += 60
        elif event["level"] == "CRITICAL":
            score += 90

        msg = event["message"].lower()

        if "failed" in msg:
            score += 20
        if "timeout" in msg:
            score += 15
        if "ransomware" in msg:
            score += 40
        if "scan" in msg:
            score += 25

        return min(score, 100)

    def classify(self, score: int) -> str:
        if score >= 90:
            return "CRITICAL"
        elif score >= 70:
            return "HIGH"
        elif score >= 50:
            return "MEDIUM"
        return "LOW"

    def process(self, event: dict):
        h = self._hash_event(event)

        if self._is_duplicate(h):
            return

        if self._rate_limited(event["source"]):
            return

        score = self.score(event)

        if score < 50:
            return  # ignore low-risk noise

        alert = {
            "id": h,
            "timestamp": datetime.now().isoformat(),
            "source": event["source"],
            "host": event["host"],
            "message": event["message"],
            "score": score,
            "severity": self.classify(score),
        }

        STORE.add(alert)

        self.notify(alert)

    def notify(self, alert: dict):
        color = Fore.YELLOW
        if alert["severity"] == "HIGH":
            color = Fore.MAGENTA
        if alert["severity"] == "CRITICAL":
            color = Fore.RED

        print(
            color
            + f"[ALERT] {alert['severity']} | {alert['message']} | SCORE={alert['score']}"
        )


# =============================================================================
# API SERVER
# =============================================================================


class AlertAPI(BaseHTTPRequestHandler):

    def _json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/alerts":
            severity = params.get("severity", [None])[0]
            return self._json(STORE.list(severity))

        if path == "/health":
            return self._json({"status": "ok", "total_alerts": len(STORE.alerts)})

        self.send_response(404)
        self.end_headers()


# =============================================================================
# DASHBOARD
# =============================================================================


class Dashboard:

    def render(self):
        while True:
            print("\033c", end="")

            alerts = STORE.list()

            print("=" * 80)
            print("INTELLIGENT ALERT SYSTEM (SOC ENGINE)")
            print("=" * 80)

            print(f"Total Alerts: {len(alerts)}")
            print("\nLATEST ALERTS:\n")

            for a in alerts[-15:]:
                color = ""
                if a["severity"] == "CRITICAL":
                    color = "\033[91m"
                elif a["severity"] == "HIGH":
                    color = "\033[95m"
                elif a["severity"] == "MEDIUM":
                    color = "\033[93m"

                print(color + f"[{a['severity']}] {a['message']} | SCORE={a['score']}")

            time.sleep(2)


# =============================================================================
# SERVICE
# =============================================================================


class AlertService:

    def __init__(self):
        self.engine = AlertEngine()
        self.generator = EventGenerator()
        self.dashboard = Dashboard()

    def start_api(self):
        server = HTTPServer(("0.0.0.0", PORT), AlertAPI)
        print(Fore.CYAN + f"Alert API running on http://localhost:{PORT}")
        server.serve_forever()

    def start_stream(self):
        while True:
            event = self.generator.generate()
            self.engine.process(event)
            time.sleep(0.5)

    def start(self):
        print(Fore.GREEN + "Starting Intelligent Alert System...")

        threading.Thread(target=self.start_stream, daemon=True).start()
        threading.Thread(target=self.dashboard.render, daemon=True).start()
        threading.Thread(target=self.start_api, daemon=True).start()

        while True:
            time.sleep(1)


# =============================================================================
# MAIN
# =============================================================================


def main():
    AlertService().start()


if __name__ == "__main__":
    main()
