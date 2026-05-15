"""
================================================================================
Project : Security Dashboard Data Engine
File    : project_20_security_dashboard_data.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
Backend data engine for a SOC Security Dashboard that:

- Aggregates security metrics from logs, SIEM, alerts
- Builds real-time KPIs (Threat Score, Active Attacks, Blocked IPs)
- Maintains time-series security data
- Provides REST API for dashboard consumption
- Simulates enterprise SOC metrics layer

Designed for:
- SOC dashboards (Grafana / custom UI)
- SIEM visualization layer
- Cybersecurity analytics

================================================================================
"""

from __future__ import annotations

import time
import json
import random
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from collections import deque, defaultdict

try:
    from colorama import Fore, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = ""

    Fore = Dummy()

# =============================================================================
# CONFIG
# =============================================================================

PORT = 8100
MAX_POINTS = 300

# =============================================================================
# METRICS ENGINE (SOC CORE DATA LAYER)
# =============================================================================


class MetricsEngine:
    def __init__(self):
        self.lock = threading.Lock()

        self.threat_score = 0
        self.active_attacks = 0
        self.blocked_ips = 0
        self.total_events = 0

        self.timeline = deque(maxlen=MAX_POINTS)

    def update(self):
        """Simulated SOC data updates"""

        with self.lock:
            # simulate fluctuations
            self.total_events += random.randint(5, 20)

            self.active_attacks = max(0, self.active_attacks + random.randint(-2, 3))
            self.blocked_ips = max(0, self.blocked_ips + random.randint(-1, 2))

            self.threat_score = max(
                0, min(100, self.threat_score + random.randint(-5, 6))
            )

            snapshot = {
                "timestamp": datetime.now().isoformat(),
                "threat_score": self.threat_score,
                "active_attacks": self.active_attacks,
                "blocked_ips": self.blocked_ips,
                "total_events": self.total_events,
            }

            self.timeline.append(snapshot)

    def get_latest(self):
        with self.lock:
            return {
                "threat_score": self.threat_score,
                "active_attacks": self.active_attacks,
                "blocked_ips": self.blocked_ips,
                "total_events": self.total_events,
            }

    def get_timeline(self):
        with self.lock:
            return list(self.timeline)


ENGINE = MetricsEngine()

# =============================================================================
# BACKGROUND SIMULATOR
# =============================================================================


class SOCSimulator:
    def run(self):
        while True:
            ENGINE.update()
            time.sleep(1)


# =============================================================================
# API SERVER
# =============================================================================


class DashboardAPI(BaseHTTPRequestHandler):

    def _json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())

    def do_GET(self):
        if self.path == "/metrics":
            return self._json(ENGINE.get_latest())

        if self.path == "/timeline":
            return self._json(ENGINE.get_timeline())

        if self.path == "/health":
            return self._json({"status": "ok", "timestamp": datetime.now().isoformat()})

        self.send_response(404)
        self.end_headers()


class APIServer:
    def start(self):
        server = HTTPServer(("0.0.0.0", PORT), DashboardAPI)
        print(Fore.CYAN + f"SOC Dashboard API running on http://localhost:{PORT}")
        server.serve_forever()


# =============================================================================
# SIMPLE CLI DASHBOARD
# =============================================================================


class Dashboard:

    def render(self):
        while True:
            data = ENGINE.get_latest()

            print("\033c", end="")
            print("=" * 80)
            print("SECURITY DASHBOARD DATA ENGINE (SOC METRICS)")
            print("=" * 80)

            def bar(val):
                return "█" * (val // 5)

            print(
                f"Threat Score     : {data['threat_score']} {bar(data['threat_score'])}"
            )
            print(f"Active Attacks   : {data['active_attacks']}")
            print(f"Blocked IPs      : {data['blocked_ips']}")
            print(f"Total Events     : {data['total_events']}")

            print("\nLIVE SOC STATUS: SIMULATED REAL-TIME FEED")

            time.sleep(1)


# =============================================================================
# ALERT GENERATOR (SIMULATION LAYER)
# =============================================================================


class ThreatSimulator:

    def run(self):
        while True:
            with ENGINE.lock:
                # random threat spikes
                if random.random() > 0.7:
                    ENGINE.active_attacks += random.randint(1, 3)

                if random.random() > 0.8:
                    ENGINE.blocked_ips += 1

                if random.random() > 0.6:
                    ENGINE.threat_score += random.randint(5, 15)

                ENGINE.threat_score = min(100, ENGINE.threat_score)

            time.sleep(2)


# =============================================================================
# SERVICE BOOTSTRAP
# =============================================================================


class SOCService:

    def __init__(self):
        self.api = APIServer()
        self.dashboard = Dashboard()
        self.simulator = SOCSimulator()
        self.threats = ThreatSimulator()

    def start(self):
        print(Fore.GREEN + "Starting Security Dashboard Data Engine...")

        threading.Thread(target=self.simulator.run, daemon=True).start()
        threading.Thread(target=self.threats.run, daemon=True).start()
        threading.Thread(target=self.dashboard.render, daemon=True).start()
        threading.Thread(target=self.api.start, daemon=True).start()

        while True:
            time.sleep(1)


# =============================================================================
# MAIN
# =============================================================================


def main():
    SOCService().start()


if __name__ == "__main__":
    main()
"""
================================================================================
Project : Multi-Agent Security System Core
File    : project_21_multi_agent_security.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
Multi-Agent Security System simulating AI SOC team where multiple agents work:

- Threat Detection Agent
- Log Analysis Agent
- Firewall Decision Agent
- Incident Response Agent
- Alert Coordination Agent

Each agent communicates via shared event bus.
System simulates autonomous SOC behavior (AI-driven security operations).

================================================================================
"""

from __future__ import annotations

import time
import threading
import random
from datetime import datetime
from collections import deque

try:
    from colorama import Fore, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = ""

    Fore = Dummy()

# =============================================================================
# SHARED EVENT BUS
# =============================================================================


class EventBus:
    def __init__(self):
        self.events = deque(maxlen=500)
        self.lock = threading.Lock()

    def publish(self, event: dict):
        with self.lock:
            self.events.append(event)

    def get_all(self):
        with self.lock:
            return list(self.events)


BUS = EventBus()

# =============================================================================
# BASE AGENT
# =============================================================================


class BaseAgent:
    def __init__(self, name: str):
        self.name = name

    def emit(self, event_type: str, message: str, severity: str = "INFO", meta=None):
        event = {
            "timestamp": datetime.now().isoformat(),
            "agent": self.name,
            "type": event_type,
            "message": message,
            "severity": severity,
            "meta": meta or {},
        }
        BUS.publish(event)


# =============================================================================
# THREAT DETECTION AGENT
# =============================================================================


class ThreatDetectionAgent(BaseAgent):
    def run(self):
        threats = [
            "Port scan detected",
            "Brute force attack suspected",
            "SQL injection attempt",
            "Malware signature found",
            "Suspicious login pattern",
        ]

        while True:
            msg = random.choice(threats)
            sev = random.choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"])

            self.emit(
                "THREAT_DETECTED", msg, sev, {"confidence": random.randint(50, 99)}
            )
            time.sleep(2)


# =============================================================================
# LOG ANALYSIS AGENT
# =============================================================================


class LogAnalysisAgent(BaseAgent):
    def run(self):
        logs = [
            "User login success",
            "Failed password attempt",
            "Database timeout",
            "Service restarted",
            "Unauthorized access attempt",
        ]

        while True:
            msg = random.choice(logs)
            self.emit("LOG_ANALYSIS", msg, "INFO", {"source": "auth-system"})
            time.sleep(1.5)


# =============================================================================
# FIREWALL AGENT
# =============================================================================


class FirewallAgent(BaseAgent):
    def run(self):
        actions = ["ALLOW", "BLOCK", "RATE_LIMIT"]

        while True:
            action = random.choice(actions)

            self.emit(
                "FIREWALL_DECISION",
                f"Firewall action: {action}",
                "WARNING" if action != "ALLOW" else "INFO",
                {"action": action, "ip": f"192.168.1.{random.randint(2,200)}"},
            )

            time.sleep(3)


# =============================================================================
# INCIDENT RESPONSE AGENT
# =============================================================================


class IncidentResponseAgent(BaseAgent):
    def run(self):
        responses = [
            "Isolating host",
            "Blocking IP range",
            "Triggering forensic snapshot",
            "Escalating to SOC analyst",
            "Applying mitigation rules",
        ]

        while True:
            msg = random.choice(responses)

            self.emit(
                "INCIDENT_RESPONSE",
                msg,
                "MEDIUM",
                {"ticket_id": random.randint(1000, 9999)},
            )
            time.sleep(4)


# =============================================================================
# COORDINATION AGENT (ORCHESTRATOR)
# =============================================================================


class CoordinationAgent(BaseAgent):

    def analyze(self):
        events = BUS.get_all()

        threat_count = sum(1 for e in events if e["type"] == "THREAT_DETECTED")
        firewall_events = sum(1 for e in events if e["type"] == "FIREWALL_DECISION")

        if threat_count > 5:
            self.emit(
                "COORDINATION",
                "High threat volume detected",
                "CRITICAL",
                {"threat_count": threat_count},
            )

        if firewall_events > 8:
            self.emit(
                "COORDINATION",
                "Firewall overload detected",
                "HIGH",
                {"firewall_events": firewall_events},
            )


# =============================================================================
# DASHBOARD
# =============================================================================


class Dashboard:

    def render(self):
        while True:
            events = BUS.get_all()[-20:]

            print("\033c", end="")
            print(Fore.GREEN + "=" * 80)
            print(Fore.GREEN + "MULTI-AGENT SECURITY SYSTEM (AI SOC SIMULATION)")
            print(Fore.GREEN + "=" * 80)

            for e in events:
                color = Fore.WHITE

                if e["severity"] == "CRITICAL":
                    color = Fore.RED
                elif e["severity"] == "HIGH":
                    color = Fore.MAGENTA
                elif e["severity"] == "MEDIUM":
                    color = Fore.YELLOW

                print(color + f"[{e['agent']}] {e['type']} -> {e['message']}")

            time.sleep(2)


# =============================================================================
# SERVICE
# =============================================================================


class MultiAgentSystem:

    def __init__(self):
        self.agents = [
            ThreatDetectionAgent("Threat-Agent"),
            LogAnalysisAgent("Log-Agent"),
            FirewallAgent("Firewall-Agent"),
            IncidentResponseAgent("Response-Agent"),
        ]
        self.coordinator = CoordinationAgent("Coordinator")
        self.dashboard = Dashboard()

    def start(self):
        print(Fore.GREEN + "Starting Multi-Agent Security System...")

        for a in self.agents:
            threading.Thread(target=a.run, daemon=True).start()

        threading.Thread(target=self.dashboard.render, daemon=True).start()

        while True:
            self.coordinator.analyze()
            time.sleep(5)


# =============================================================================
# MAIN
# =============================================================================


def main():
    MultiAgentSystem().start()


if __name__ == "__main__":
    main()
