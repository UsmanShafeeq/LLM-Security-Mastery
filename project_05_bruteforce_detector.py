import re
import time
import json
import signal
import logging
from pathlib import Path
from collections import defaultdict, deque
from logging.handlers import RotatingFileHandler


class BruteForceDetector:

    FAILED_PATTERNS = (
        r"Failed password",
        r"authentication failure",
        r"Invalid user",
        r"Failed login",
    )

    IP_PATTERN = r"(?:\d{1,3}\.){3}\d{1,3}"

    def __init__(
        self, log_source="auth.log", threshold=5, interval=60, auto_block=False
    ):

        self.log_source = Path(log_source)
        self.threshold = threshold
        self.interval = interval
        self.auto_block = auto_block

        self.activity = defaultdict(deque)
        self.blocked = set()
        self.alerts = []

        self.running = True

        self._setup_logging()

    def _setup_logging(self):

        self.logger = logging.getLogger("bf_detector")
        self.logger.setLevel(logging.INFO)

        formatter = logging.Formatter("[%(asctime)s] %(levelname)s - %(message)s")

        file_handler = RotatingFileHandler(
            "detector.log", maxBytes=5_000_000, backupCount=3
        )

        file_handler.setFormatter(formatter)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)

        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)

    def extract_ip(self, line):

        match = re.search(self.IP_PATTERN, line)

        if match:
            return match.group()

        return None

    def is_failed_attempt(self, line):

        return any(
            re.search(pattern, line, re.IGNORECASE) for pattern in self.FAILED_PATTERNS
        )

    def cleanup_old_attempts(self, ip):

        now = time.time()

        while self.activity[ip]:
            if now - self.activity[ip][0] > self.interval:
                self.activity[ip].popleft()
            else:
                break

    def register_attempt(self, ip):

        self.activity[ip].append(time.time())
        self.cleanup_old_attempts(ip)

    def attack_detected(self, ip):

        return len(self.activity[ip]) >= self.threshold

    def build_alert(self, ip):

        payload = {
            "ip": ip,
            "attempts": len(self.activity[ip]),
            "timestamp": int(time.time()),
            "severity": "high",
            "type": "bruteforce",
        }

        self.alerts.append(payload)

        self.logger.warning(
            f"Brute force detected | "
            f"IP={payload['ip']} "
            f"Attempts={payload['attempts']}"
        )

        self.export_alert(payload)

        if self.auto_block:
            self.block_ip(ip)

    def block_ip(self, ip):

        if ip in self.blocked:
            return

        self.blocked.add(ip)

        self.logger.warning(f"IP blocked: {ip}")

        # Linux firewall example
        # os.system(f"iptables -A INPUT -s {ip} -j DROP")

    def export_alert(self, payload):

        alert_file = Path("alerts.json")

        existing = []

        if alert_file.exists():

            try:
                existing = json.loads(alert_file.read_text())
            except Exception:
                existing = []

        existing.append(payload)

        alert_file.write_text(json.dumps(existing, indent=4))

    def process_line(self, line):

        if not self.is_failed_attempt(line):
            return

        ip = self.extract_ip(line)

        if not ip:
            return

        self.register_attempt(ip)

        attempts = len(self.activity[ip])

        self.logger.info(f"Failed login detected | " f"IP={ip} Count={attempts}")

        if self.attack_detected(ip):
            self.build_alert(ip)

    def analyze_existing_logs(self):

        if not self.log_source.exists():

            self.logger.error(f"Log file not found: {self.log_source}")

            return

        with self.log_source.open("r", encoding="utf-8", errors="ignore") as stream:

            for line in stream:
                self.process_line(line)

    def monitor(self):

        self.logger.info("Realtime monitoring started")

        with self.log_source.open("r", encoding="utf-8", errors="ignore") as stream:

            stream.seek(0, 2)

            while self.running:

                line = stream.readline()

                if not line:
                    time.sleep(1)
                    continue

                self.process_line(line)

    def stats(self):

        return {
            "tracked_ips": len(self.activity),
            "blocked_ips": len(self.blocked),
            "alerts": len(self.alerts),
        }

    def shutdown(self, *_):

        self.running = False

        stats = self.stats()

        self.logger.info(
            "Shutdown complete | "
            f"IPs={stats['tracked_ips']} "
            f"Blocked={stats['blocked_ips']} "
            f"Alerts={stats['alerts']}"
        )


def main():

    detector = BruteForceDetector(
        log_source="auth.log", threshold=5, interval=60, auto_block=False
    )

    signal.signal(signal.SIGINT, detector.shutdown)
    signal.signal(signal.SIGTERM, detector.shutdown)

    detector.analyze_existing_logs()
    detector.monitor()


if __name__ == "__main__":
    main()
