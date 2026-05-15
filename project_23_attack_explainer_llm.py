"""
================================================================================
Project : Attack Explainer LLM Simulator
File    : project_23_attack_explainer_llm.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
Security-focused LLM-style Attack Explainer that:

- Takes raw attack descriptions or security events
- Explains what is happening (LLM-style reasoning)
- Maps attacks to MITRE ATT&CK techniques (simulated)
- Provides impact analysis
- Generates remediation steps
- Gives SOC-friendly human-readable reports
- Exposes REST API for integration

NOTE:
This is a simulated LLM explainer (rule + heuristic based)
not a real large language model.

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

PORT = 8120
MAX_HISTORY = 500

# =============================================================================
# KNOWLEDGE BASE (SIMULATED MITRE + SECURITY INTELLIGENCE)
# =============================================================================

ATTACK_KB = {
    "sql injection": {
        "tactic": "Initial Access",
        "technique": "T1190 - Exploit Public-Facing Application",
        "impact": "Database compromise, data exfiltration",
        "severity": "HIGH",
    },
    "brute force": {
        "tactic": "Credential Access",
        "technique": "T1110 - Brute Force",
        "impact": "Account takeover risk",
        "severity": "HIGH",
    },
    "port scan": {
        "tactic": "Discovery",
        "technique": "T1046 - Network Service Discovery",
        "impact": "Reconnaissance phase detected",
        "severity": "MEDIUM",
    },
    "ransomware": {
        "tactic": "Impact",
        "technique": "T1486 - Data Encrypted for Impact",
        "impact": "System encryption and business disruption",
        "severity": "CRITICAL",
    },
    "ddos": {
        "tactic": "Impact",
        "technique": "T1499 - Endpoint Denial of Service",
        "impact": "Service downtime",
        "severity": "HIGH",
    },
    "phishing": {
        "tactic": "Initial Access",
        "technique": "T1566 - Phishing",
        "impact": "Credential theft",
        "severity": "HIGH",
    },
    "malware": {
        "tactic": "Execution",
        "technique": "T1204 - User Execution",
        "impact": "System compromise",
        "severity": "CRITICAL",
    },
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
# ATTACK EXPLAINER ENGINE (LLM SIMULATION)
# =============================================================================


class AttackExplainerLLM:

    def explain(self, text: str) -> dict:
        text_l = text.lower()

        match_key = None
        best_conf = 0
        kb = None

        # pattern matching
        for k, v in ATTACK_KB.items():
            if k in text_l:
                conf = random.randint(70, 95)
                if conf > best_conf:
                    best_conf = conf
                    match_key = k
                    kb = v

        # fallback reasoning
        if not match_key:
            if any(
                x in text_l for x in ["error", "fail", "unauthorized", "suspicious"]
            ):
                kb = {
                    "tactic": "Anomaly",
                    "technique": "Unknown",
                    "impact": "Requires investigation",
                    "severity": "MEDIUM",
                }
                best_conf = 55
            else:
                kb = {
                    "tactic": "Benign",
                    "technique": "None",
                    "impact": "No security impact detected",
                    "severity": "LOW",
                }
                best_conf = 20

        explanation = self._generate_explanation(text, kb)

        result = {
            "input": text,
            "matched_attack": match_key or "none",
            "confidence": best_conf,
            "tactic": kb["tactic"],
            "technique": kb["technique"],
            "impact": kb["impact"],
            "severity": kb["severity"],
            "explanation": explanation,
            "timestamp": datetime.now().isoformat(),
        }

        return result

    def _generate_explanation(self, text: str, kb: dict) -> str:
        return (
            f"The system detected a potential security event: '{text}'. "
            f"This maps to tactic '{kb['tactic']}' with technique '{kb['technique']}'. "
            f"Expected impact: {kb['impact']}. "
            f"Recommended action: isolate affected system, analyze logs, and apply mitigation."
        )


EXPLAINER = AttackExplainerLLM()

# =============================================================================
# STREAM SIMULATOR
# =============================================================================

SAMPLES = [
    "SQL injection attempt detected on login page",
    "Multiple brute force login failures",
    "Network port scan from external IP",
    "Ransomware encrypting files rapidly",
    "DDoS traffic spike observed",
    "Phishing email campaign detected",
    "Unknown suspicious activity in system logs",
    "Normal user login successful",
]


class StreamEngine:

    def run(self):
        while True:
            text = random.choice(SAMPLES)
            result = EXPLAINER.explain(text)
            STORE.add(result)

            color = Fore.WHITE
            if result["severity"] == "CRITICAL":
                color = Fore.RED
            elif result["severity"] == "HIGH":
                color = Fore.MAGENTA
            elif result["severity"] == "MEDIUM":
                color = Fore.YELLOW

            print(color + f"[EXPLAINED] {result['severity']} | {text}")

            time.sleep(2)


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

        if path == "/explain":
            text = params.get("text", [""])[0]
            return self._json(EXPLAINER.explain(text))

        if path == "/history":
            return self._json(STORE.get_all())

        if path == "/health":
            return self._json({"status": "ok", "items": len(STORE.data)})

        self.send_response(404)
        self.end_headers()


class APIServer:

    def start(self):
        server = HTTPServer(("0.0.0.0", PORT), Handler)
        print(
            Fore.CYAN + f"Attack Explainer LLM API running on http://localhost:{PORT}"
        )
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
            print(Fore.GREEN + "ATTACK EXPLAINER LLM (SOC INTELLIGENCE)")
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
                    color + f"[{d['severity']}] {d['input']}\n -> {d['explanation']}\n"
                )

            time.sleep(2)


# =============================================================================
# SERVICE
# =============================================================================


class AttackExplainerService:

    def __init__(self):
        self.stream = StreamEngine()
        self.api = APIServer()
        self.dashboard = Dashboard()

    def start(self):
        print(Fore.GREEN + "Starting Attack Explainer LLM System...")

        threading.Thread(target=self.stream.run, daemon=True).start()
        threading.Thread(target=self.api.start, daemon=True).start()
        threading.Thread(target=self.dashboard.render, daemon=True).start()

        while True:
            time.sleep(1)


# =============================================================================
# MAIN
# =============================================================================


def main():
    AttackExplainerService().start()


if __name__ == "__main__":
    main()
