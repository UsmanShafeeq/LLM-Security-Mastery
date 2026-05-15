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
System simulates autonomous SOC behavior.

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
# EVENT BUS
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
            self.emit(
                "THREAT_DETECTED",
                random.choice(threats),
                random.choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
                {"confidence": random.randint(50, 99)},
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
            self.emit(
                "LOG_ANALYSIS", random.choice(logs), "INFO", {"source": "auth-system"}
            )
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
        actions = [
            "Isolating host",
            "Blocking IP range",
            "Triggering forensic snapshot",
            "Escalating to SOC analyst",
            "Applying mitigation rules",
        ]

        while True:
            self.emit(
                "INCIDENT_RESPONSE",
                random.choice(actions),
                "MEDIUM",
                {"ticket_id": random.randint(1000, 9999)},
            )
            time.sleep(4)


# =============================================================================
# COORDINATOR AGENT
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
            print(Fore.GREEN + "MULTI-AGENT SECURITY SYSTEM (AI SOC)")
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
# SYSTEM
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

        for agent in self.agents:
            threading.Thread(target=agent.run, daemon=True).start()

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
