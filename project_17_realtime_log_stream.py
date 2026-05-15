"""
================================================================================
Project : Real-Time Log Stream Engine (SOC Edition)
File    : project_17_realtime_log_stream.py
Author  : Usman Shafeeq
Version : 2.0 (Upgraded)
================================================================================

Upgrades:
---------
- Thread-safe event system (Lock protected)
- SSE (Server-Sent Events) real-time stream
- Filterable REST API (/logs?level=ERROR)
- Health endpoint (/health)
- Improved performance (deque-based buffer)
- Cleaner SOC-style architecture
- Better scalability for monitoring systems

Use Cases:
----------
- SOC dashboards
- SIEM pipeline prototype
- DevOps observability
- AI security log ingestion

================================================================================
"""

from __future__ import annotations

import os
import time
import json
import queue
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from collections import deque
from urllib.parse import urlparse, parse_qs

try:
    from colorama import Fore, Style, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET_ALL = ""

    Fore = Style = Dummy()

# =============================================================================
# CONFIG
# =============================================================================

LOG_FILES = ["system.log", "security.log", "application.log"]
PORT = 8088
POLL_INTERVAL = 0.5
MAX_BUFFER = 500

# =============================================================================
# THREAD SAFE EVENT BUS (UPGRADED)
# =============================================================================


class LogEventBus:
    def __init__(self):
        self.subscribers = []
        self.buffer = deque(maxlen=MAX_BUFFER)
        self.lock = threading.Lock()

    def publish(self, event: dict):
        with self.lock:
            self.buffer.append(event)

        for callback in self.subscribers:
            try:
                callback(event)
            except Exception:
                pass

    def subscribe(self, callback):
        self.subscribers.append(callback)

    def get_logs(self, level: str | None = None):
        with self.lock:
            if level:
                return [e for e in list(self.buffer) if e["level"] == level]
            return list(self.buffer)


EVENT_BUS = LogEventBus()

# =============================================================================
# LOG TAILER
# =============================================================================


class LogTailer:
    def __init__(self, file_path: str, bus: LogEventBus):
        self.file_path = file_path
        self.bus = bus

    def follow(self):
        if not os.path.exists(self.file_path):
            open(self.file_path, "a").close()

        with open(self.file_path, "r", encoding="utf-8") as f:
            f.seek(0, os.SEEK_END)

            while True:
                line = f.readline()
                if not line:
                    time.sleep(POLL_INTERVAL)
                    continue
                self.bus.publish(self.parse(line.strip()))

    def parse(self, line: str) -> dict:
        level = "INFO"
        if "ERROR" in line:
            level = "ERROR"
        elif "WARNING" in line:
            level = "WARNING"
        elif "CRITICAL" in line:
            level = "CRITICAL"

        return {
            "timestamp": datetime.now().isoformat(),
            "file": self.file_path,
            "level": level,
            "message": line,
        }


# =============================================================================
# LOG MANAGER
# =============================================================================


class LogManager:
    def __init__(self, files, bus):
        self.files = files
        self.bus = bus

    def start(self):
        for f in self.files:
            t = LogTailer(f, self.bus)
            threading.Thread(target=t.follow, daemon=True).start()


# =============================================================================
# DASHBOARD
# =============================================================================


class ConsoleDashboard:
    def __init__(self):
        EVENT_BUS.subscribe(self.on_event)
        self.events = deque(maxlen=50)

    def on_event(self, event):
        self.events.append(event)

    def render(self):
        while True:
            os.system("cls" if os.name == "nt" else "clear")
            print(Fore.GREEN + "=" * 80)
            print(Fore.GREEN + "REAL-TIME LOG STREAM (SOC EDITION)")
            print(Fore.GREEN + "=" * 80)

            for e in list(self.events)[-20:]:
                color = Fore.WHITE
                if e["level"] == "ERROR":
                    color = Fore.RED
                elif e["level"] == "WARNING":
                    color = Fore.YELLOW
                elif e["level"] == "CRITICAL":
                    color = Fore.MAGENTA

                print(color + f"[{e['level']}] {e['message']}")

            time.sleep(1)


# =============================================================================
# HTTP API + SSE STREAM
# =============================================================================


class StreamHandler(BaseHTTPRequestHandler):

    def _send_json(self, data):
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/health":
            return self._send_json({"status": "ok", "time": str(datetime.now())})

        if path == "/logs":
            level = params.get("level", [None])[0]
            return self._send_json(EVENT_BUS.get_logs(level))

        if path == "/stream":
            self.send_response(200)
            self.send_header("Content-type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            last_len = 0
            while True:
                logs = EVENT_BUS.get_logs()
                new_logs = logs[last_len:]
                last_len = len(logs)

                for log in new_logs:
                    self.wfile.write(f"data: {json.dumps(log)}\n\n".encode())

                time.sleep(1)
            return

        self.send_response(404)
        self.end_headers()


class APIServer:
    def start(self):
        server = HTTPServer(("0.0.0.0", PORT), StreamHandler)
        print(Fore.CYAN + f"SOC API running on http://localhost:{PORT}")
        server.serve_forever()


# =============================================================================
# FAKE LOG GENERATOR
# =============================================================================


class FakeLogGenerator:
    LOGS = [
        "INFO System boot completed",
        "WARNING CPU usage high",
        "ERROR Database timeout",
        "CRITICAL Kernel panic detected",
        "INFO User login success",
        "ERROR API failure",
    ]

    def start(self):
        import random

        while True:
            for f in LOG_FILES:
                with open(f, "a") as file:
                    file.write(random.choice(self.LOGS) + "\n")
            time.sleep(1)


# =============================================================================
# SERVICE
# =============================================================================


class LogStreamService:
    def __init__(self):
        self.manager = LogManager(LOG_FILES, EVENT_BUS)
        self.dashboard = ConsoleDashboard()
        self.api = APIServer()
        self.generator = FakeLogGenerator()

    def start(self):
        print(Fore.GREEN + "Starting SOC Log Stream Engine v2...")

        threading.Thread(target=self.generator.start, daemon=True).start()
        threading.Thread(target=self.dashboard.render, daemon=True).start()
        threading.Thread(target=self.api.start, daemon=True).start()

        self.manager.start()

        while True:
            time.sleep(1)


# =============================================================================
# MAIN
# =============================================================================


def main():
    LogStreamService().start()


if __name__ == "__main__":
    main()
