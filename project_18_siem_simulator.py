"""
================================================================================
Project : SIEM Simulator Core Engine
File    : project_18_siem_simulator.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
Lightweight SIEM (Security Information and Event Management) simulator that:

- Ingests logs from multiple sources
- Normalizes security events
- Applies correlation rules
- Detects anomalies using scoring engine
- Generates alerts (SOC-style)
- Stores in-memory event lake
- Provides REST API for querying events

This is a production-style simulation of SIEM systems like:
- Splunk (simplified)
- ELK Stack (mini version)
- Wazuh (conceptual)

================================================================================
"""

from __future__ import annotations

import os
import time
import json
import threading
import random
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from collections import deque, defaultdict
from urllib.parse import urlparse, parse_qs

try:
    from colorama import Fore, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ""

    Fore = Dummy()

# =============================================================================
# CONFIG
# =============================================================================

PORT = 8090
MAX_EVENTS = 2000
ALERT_THRESHOLD = 70

# =============================================================================
# EVENT LAYER (SIEM CORE STORAGE)
# =============================================================================


class EventStore:
    def __init__(self):
        self.events = deque(maxlen=MAX_EVENTS)
        self.alerts = deque(maxlen=500)
        self.lock = threading.Lock()

    def add_event(self, event: dict):
        with self.lock:
            self.events.append(event)

    def add_alert(self, alert: dict):
        with self.lock:
            self.alerts.append(alert)

    def get_events(self, level=None):
        with self.lock:
            if level:
                return [e for e in self.events if e["level"] == level]
            return list(self.events)

    def get_alerts(self):
        with self.lock:
            return list(self.alerts)


STORE = EventStore()

# =============================================================================
# LOG SOURCES (SIMULATED AGENTS)
# =============================================================================


class LogSource:
    def __init__(self, name: str):
        self.name = name

    def generate(self):
        templates = [
            ("INFO", "User login successful"),
            ("WARNING", "Multiple failed login attempts"),
            ("ERROR", "Database connection timeout"),
            ("CRITICAL", "Possible ransomware activity detected"),
            ("INFO", "File accessed"),
            ("WARNING", "Suspicious port scan detected"),
            ("ERROR", "API authentication failed"),
        ]

        level, msg = random.choice(templates)

        return {
            "timestamp": datetime.now().isoformat(),
            "source": self.name,
            "level": level,
            "message": msg,
            "host": f"10.0.0.{random.randint(2, 200)}",
        }


# =============================================================================
# CORRELATION ENGINE
# =============================================================================


class CorrelationEngine:

    def score_event(self, event: dict) -> int:
        score = 0

        if event["level"] == "INFO":
            score += 5
        elif event["level"] == "WARNING":
            score += 25
        elif event["level"] == "ERROR":
            score += 50
        elif event["level"] == "CRITICAL":
            score += 80

        msg = event["message"].lower()

        suspicious_patterns = [
            "failed login",
            "ransomware",
            "port scan",
            "timeout",
            "unauthorized",
            "exploit",
        ]

        for p in suspicious_patterns:
            if p in msg:
                score += 20

        # burst behavior simulation
        if random.random() > 0.85:
            score += 10

        return min(score, 100)


# =============================================================================
# SIEM ENGINE
# =============================================================================


class SIEMEngine:

    def __init__(self):
        self.engine = CorrelationEngine()
        self.sources = [
            LogSource("firewall"),
            LogSource("server"),
            LogSource("database"),
            LogSource("auth"),
        ]

    def process_event(self, event: dict):
        score = self.engine.score_event(event)

        event["risk_score"] = score

        STORE.add_event(event)

        if score >= ALERT_THRESHOLD:
            alert = {
                "timestamp": datetime.now().isoformat(),
                "host": event["host"],
                "source": event["source"],
                "message": event["message"],
                "risk_score": score,
                "severity": self.severity(score),
            }

            STORE.add_alert(alert)

            print(
                Fore.RED
                + f"[ALERT] {alert['severity']} | {alert['message']} | SCORE={score}"
            )

    def severity(self, score: int) -> str:
        if score >= 90:
            return "CRITICAL"
        elif score >= 75:
            return "HIGH"
        elif score >= 60:
            return "MEDIUM"
        return "LOW"

    def start_stream(self):
        while True:
            source = random.choice(self.sources)
            event = source.generate()
            self.process_event(event)
            time.sleep(0.5)


# =============================================================================
# API SERVER
# =============================================================================


class SIEMAPI(BaseHTTPRequestHandler):

    def _json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/events":
            level = params.get("level", [None])[0]
            return self._json(STORE.get_events(level))

        if path == "/alerts":
            return self._json(STORE.get_alerts())

        if path == "/health":
            return self._json(
                {
                    "status": "ok",
                    "events": len(STORE.events),
                    "alerts": len(STORE.alerts),
                }
            )

        self.send_response(404)
        self.end_headers()


# =============================================================================
# DASHBOARD (CLI)
# =============================================================================


class Dashboard:

    def render(self):
        while True:
            os.system("cls" if os.name == "nt" else "clear")

            print(Fore.GREEN + "=" * 80)
            print(Fore.GREEN + "SIEM SIMULATOR - REAL TIME SECURITY OPERATIONS")
            print(Fore.GREEN + "=" * 80)

            print(
                Fore.CYAN + f"Events: {len(STORE.events)} | Alerts: {len(STORE.alerts)}"
            )

            print("\nLATEST ALERTS:\n")

            for a in list(STORE.alerts)[-10:]:
                color = Fore.YELLOW
                if a["severity"] == "CRITICAL":
                    color = Fore.RED
                elif a["severity"] == "HIGH":
                    color = Fore.MAGENTA

                print(
                    color
                    + f"[{a['severity']}] {a['message']} | SCORE={a['risk_score']}"
                )

            time.sleep(2)


# =============================================================================
# SERVICE BOOTSTRAP
# =============================================================================


class SIEMService:

    def __init__(self):
        self.engine = SIEMEngine()
        self.dashboard = Dashboard()

    def start_api(self):
        server = HTTPServer(("0.0.0.0", PORT), SIEMAPI)
        print(Fore.CYAN + f"SIEM API running on http://localhost:{PORT}")
        server.serve_forever()

    def start(self):
        print(Fore.GREEN + "Starting SIEM Simulator Engine...")

        threading.Thread(target=self.engine.start_stream, daemon=True).start()
        threading.Thread(target=self.dashboard.render, daemon=True).start()
        threading.Thread(target=self.start_api, daemon=True).start()

        while True:
            time.sleep(1)


# =============================================================================
# MAIN
# =============================================================================


def main():
    SIEMService().start()


if __name__ == "__main__":
    main()
