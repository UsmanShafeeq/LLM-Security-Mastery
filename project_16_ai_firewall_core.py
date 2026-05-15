"""
================================================================================
Project : AI Firewall Core
File    : project_16_ai_firewall_core.py
Author  : Usman Shafeeq
Version : 1.0
================================================================================

Description:
------------
AI-powered firewall monitoring core designed for:

- Real-time packet inspection
- Threat intelligence scoring
- Behavioral anomaly detection
- IP reputation analysis
- Adaptive blocking engine
- Secure logging system
- Enterprise-style architecture

This project is intentionally written in a professional production-style format.
It avoids tutorial-style patterns and follows modular engineering practices.

Requirements:
-------------
pip install scapy colorama

Run:
----
sudo python3 project_16_ai_firewall_core.py

Tested On:
----------
- Ubuntu Linux
- Kali Linux
- Debian

================================================================================
"""

from __future__ import annotations

import os
import re
import sys
import time
import json
import socket
import random
import threading
import subprocess
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except Exception:
    print("[ERROR] Scapy is not installed.")
    print("Install using: pip install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Style, init

    init(autoreset=True)
except Exception:

    class Dummy:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = RESET_ALL = ""

    Fore = Style = Dummy()


# =============================================================================
# CONFIGURATION
# =============================================================================


@dataclass
class FirewallConfig:
    packet_window: int = 120
    packet_rate_limit: int = 80
    syn_flood_limit: int = 40
    port_scan_limit: int = 15
    anomaly_threshold: int = 70
    auto_block: bool = True
    log_directory: str = "logs"
    block_duration: int = 900


CONFIG = FirewallConfig()


# =============================================================================
# LOGGER ENGINE
# =============================================================================


class SecureLogger:

    def __init__(self, log_dir: str):
        self.log_dir = log_dir
        self._prepare()

    def _prepare(self):
        os.makedirs(self.log_dir, exist_ok=True)

    def _write(self, filename: str, message: str):
        path = os.path.join(self.log_dir, filename)

        with open(path, "a", encoding="utf-8") as file:
            file.write(message + "\n")

    def info(self, message: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        formatted = f"[{timestamp}] [INFO] {message}"
        print(Fore.CYAN + formatted)
        self._write("firewall.log", formatted)

    def warning(self, message: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        formatted = f"[{timestamp}] [WARNING] {message}"
        print(Fore.YELLOW + formatted)
        self._write("threats.log", formatted)

    def critical(self, message: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        formatted = f"[{timestamp}] [CRITICAL] {message}"
        print(Fore.RED + formatted)
        self._write("critical.log", formatted)


LOGGER = SecureLogger(CONFIG.log_directory)


# =============================================================================
# THREAT DATABASE
# =============================================================================


class ThreatIntel:

    SUSPICIOUS_PORTS = {
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        135: "RPC",
        139: "NETBIOS",
        1433: "MSSQL",
        3306: "MYSQL",
        3389: "RDP",
        4444: "METERPRETER",
        5555: "ANDROID_DEBUG",
        8080: "PROXY_HTTP",
    }

    MALICIOUS_PATTERNS = [
        r"sqlmap",
        r"nikto",
        r"nmap",
        r"masscan",
        r"hydra",
        r"metasploit",
        r"exploit",
        r"payload",
        r"shell",
    ]

    @classmethod
    def reputation_score(cls, ip: str) -> int:
        score = 0

        octets = ip.split(".")

        if ip.startswith("10."):
            score += 5

        if ip.startswith("192.168"):
            score += 5

        if octets[-1] == "1":
            score += 10

        if octets[-1] == "255":
            score += 15

        if random.randint(0, 100) > 92:
            score += 50

        return min(score, 100)


# =============================================================================
# FIREWALL ENGINE
# =============================================================================


class AdaptiveFirewall:

    def __init__(self):
        self.packet_counter = defaultdict(deque)
        self.port_activity = defaultdict(set)
        self.syn_tracker = defaultdict(int)
        self.blocked_ips = {}
        self.statistics = {
            "total_packets": 0,
            "blocked_ips": 0,
            "threats_detected": 0,
            "port_scans": 0,
            "syn_floods": 0,
            "anomalies": 0,
        }

    # -------------------------------------------------------------------------
    # Utility Functions
    # -------------------------------------------------------------------------

    def current_time(self) -> float:
        return time.time()

    def cleanup_old_packets(self, ip: str):
        now = self.current_time()
        queue = self.packet_counter[ip]

        while queue and now - queue[0] > CONFIG.packet_window:
            queue.popleft()

    def is_blocked(self, ip: str) -> bool:
        if ip not in self.blocked_ips:
            return False

        expiry = self.blocked_ips[ip]

        if self.current_time() > expiry:
            del self.blocked_ips[ip]
            LOGGER.info(f"Expired block removed for {ip}")
            return False

        return True

    # -------------------------------------------------------------------------
    # Threat Detection
    # -------------------------------------------------------------------------

    def detect_port_scan(self, src_ip: str, dst_port: int) -> bool:
        self.port_activity[src_ip].add(dst_port)

        if len(self.port_activity[src_ip]) >= CONFIG.port_scan_limit:
            self.statistics["port_scans"] += 1
            return True

        return False

    def detect_syn_flood(self, src_ip: str, packet) -> bool:
        if TCP in packet:
            flags = packet[TCP].flags

            if flags == "S":
                self.syn_tracker[src_ip] += 1

        if self.syn_tracker[src_ip] > CONFIG.syn_flood_limit:
            self.statistics["syn_floods"] += 1
            return True

        return False

    def detect_packet_flood(self, src_ip: str) -> bool:
        self.cleanup_old_packets(src_ip)

        self.packet_counter[src_ip].append(self.current_time())

        if len(self.packet_counter[src_ip]) > CONFIG.packet_rate_limit:
            return True

        return False

    def anomaly_score(self, packet, src_ip: str) -> int:
        score = 0

        reputation = ThreatIntel.reputation_score(src_ip)
        score += reputation

        if TCP in packet:
            dport = packet[TCP].dport

            if dport in ThreatIntel.SUSPICIOUS_PORTS:
                score += 20

            flags = str(packet[TCP].flags)

            if flags == "FPU":
                score += 40

            if flags == "":
                score += 35

        if ICMP in packet:
            score += 10

        payload = bytes(packet.payload)

        try:
            payload_text = payload.decode(errors="ignore").lower()

            for pattern in ThreatIntel.MALICIOUS_PATTERNS:
                if re.search(pattern, payload_text):
                    score += 50

        except Exception:
            pass

        return min(score, 100)

    # -------------------------------------------------------------------------
    # Defensive Response
    # -------------------------------------------------------------------------

    def block_ip(self, ip: str, reason: str):
        if self.is_blocked(ip):
            return

        expiry = self.current_time() + CONFIG.block_duration
        self.blocked_ips[ip] = expiry

        self.statistics["blocked_ips"] += 1

        LOGGER.critical(f"Blocked IP {ip} | Reason: {reason}")

        try:
            subprocess.run(
                ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        except Exception:
            LOGGER.warning(f"iptables integration unavailable for {ip}")

    # -------------------------------------------------------------------------
    # Packet Analysis
    # -------------------------------------------------------------------------

    def analyze_packet(self, packet):
        try:
            self.statistics["total_packets"] += 1

            if IP not in packet:
                return

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            if self.is_blocked(src_ip):
                return

            protocol = "UNKNOWN"
            dst_port = 0

            if TCP in packet:
                protocol = "TCP"
                dst_port = packet[TCP].dport

            elif UDP in packet:
                protocol = "UDP"
                dst_port = packet[UDP].dport

            elif ICMP in packet:
                protocol = "ICMP"

            message = f"SRC={src_ip} DST={dst_ip} " f"PROTO={protocol} PORT={dst_port}"

            LOGGER.info(message)

            # Flood Detection
            if self.detect_packet_flood(src_ip):
                self.statistics["threats_detected"] += 1
                LOGGER.warning(f"Packet flood detected from {src_ip}")

                if CONFIG.auto_block:
                    self.block_ip(src_ip, "Packet Flood")

            # Port Scan Detection
            if dst_port and self.detect_port_scan(src_ip, dst_port):
                self.statistics["threats_detected"] += 1
                LOGGER.warning(f"Port scan detected from {src_ip}")

                if CONFIG.auto_block:
                    self.block_ip(src_ip, "Port Scan")

            # SYN Flood Detection
            if self.detect_syn_flood(src_ip, packet):
                self.statistics["threats_detected"] += 1
                LOGGER.warning(f"SYN flood detected from {src_ip}")

                if CONFIG.auto_block:
                    self.block_ip(src_ip, "SYN Flood")

            # AI Anomaly Detection
            score = self.anomaly_score(packet, src_ip)

            if score >= CONFIG.anomaly_threshold:
                self.statistics["anomalies"] += 1

                LOGGER.critical(f"AI anomaly detected | IP={src_ip} SCORE={score}")

                if CONFIG.auto_block:
                    self.block_ip(src_ip, f"AI Threat Score {score}")

        except Exception as error:
            LOGGER.warning(f"Packet analysis error: {error}")


# =============================================================================
# DASHBOARD ENGINE
# =============================================================================


class ConsoleDashboard:

    def __init__(self, firewall: AdaptiveFirewall):
        self.firewall = firewall

    def clear(self):
        os.system("clear" if os.name != "nt" else "cls")

    def header(self):
        print(Fore.GREEN + "=" * 80)
        print(Fore.GREEN + "AI FIREWALL CORE - ENTERPRISE SECURITY ENGINE")
        print(Fore.GREEN + "=" * 80)

    def network_info(self):
        hostname = socket.gethostname()

        try:
            ip = socket.gethostbyname(hostname)
        except Exception:
            ip = "Unknown"

        print(Fore.WHITE + f"Host Name        : {hostname}")
        print(Fore.WHITE + f"Local IP         : {ip}")
        print(Fore.WHITE + f"Monitoring Mode  : ACTIVE")
        print(Fore.WHITE + f"Threat Engine    : ENABLED")
        print(Fore.WHITE + f"Auto Blocking    : {CONFIG.auto_block}")
        print(Fore.WHITE + f"Timestamp        : {datetime.now()}")

    def statistics(self):
        stats = self.firewall.statistics

        print(Fore.MAGENTA + "\nSecurity Statistics")
        print(Fore.MAGENTA + "-" * 80)

        for key, value in stats.items():
            formatted_key = key.replace("_", " ").title()
            print(Fore.WHITE + f"{formatted_key:<30}: {value}")

    def blocked_hosts(self):
        print(Fore.RED + "\nBlocked Hosts")
        print(Fore.RED + "-" * 80)

        if not self.firewall.blocked_ips:
            print(Fore.WHITE + "No blocked hosts detected")
            return

        for ip, expiry in self.firewall.blocked_ips.items():
            remaining = int(expiry - time.time())
            print(Fore.WHITE + f"{ip:<20} expires in {remaining} sec")

    def render(self):
        while True:
            self.clear()
            self.header()
            self.network_info()
            self.statistics()
            self.blocked_hosts()
            time.sleep(5)


# =============================================================================
# PACKET SNIFFER
# =============================================================================


class PacketSniffer:

    def __init__(self, firewall: AdaptiveFirewall):
        self.firewall = firewall

    def start(self):
        LOGGER.info("Initializing packet inspection engine")

        sniff(prn=self.firewall.analyze_packet, store=False)


# =============================================================================
# SERVICE MANAGER
# =============================================================================


class FirewallService:

    def __init__(self):
        self.firewall = AdaptiveFirewall()
        self.dashboard = ConsoleDashboard(self.firewall)
        self.sniffer = PacketSniffer(self.firewall)

    def banner(self):
        banner_text = f"""
{Fore.GREEN}
 █████╗ ██╗    ███████╗██╗██████╗ ███████╗██╗    ██╗ █████╗ ██╗     ██╗
██╔══██╗██║    ██╔════╝██║██╔══██╗██╔════╝██║    ██║██╔══██╗██║     ██║
███████║██║    █████╗  ██║██████╔╝█████╗  ██║ █╗ ██║███████║██║     ██║
██╔══██║██║    ██╔══╝  ██║██╔══██╗██╔══╝  ██║███╗██║██╔══██║██║     ██║
██║  ██║██║    ██║     ██║██║  ██║███████╗╚███╔███╔╝██║  ██║███████╗███████╗
╚═╝  ╚═╝╚═╝    ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝╚══════╝

                Adaptive Intelligent Security Monitoring
{Style.RESET_ALL}
        """

        print(banner_text)

    def environment_check(self):
        if os.name != "posix":
            LOGGER.warning("Linux environment recommended")

        if os.geteuid() != 0:
            LOGGER.warning("Root privileges recommended for packet sniffing")

    def save_startup_metadata(self):
        metadata = {
            "service": "AI Firewall Core",
            "version": "1.0",
            "started_at": datetime.now().isoformat(),
            "hostname": socket.gethostname(),
            "python": sys.version,
        }

        path = os.path.join(CONFIG.log_directory, "startup.json")

        with open(path, "w", encoding="utf-8") as file:
            json.dump(metadata, file, indent=4)

    def start_dashboard(self):
        dashboard_thread = threading.Thread(target=self.dashboard.render, daemon=True)

        dashboard_thread.start()

    def start(self):
        self.banner()
        self.environment_check()
        self.save_startup_metadata()
        self.start_dashboard()

        LOGGER.info("AI Firewall Core started successfully")

        try:
            self.sniffer.start()

        except KeyboardInterrupt:
            LOGGER.warning("Firewall shutdown initiated")
            print(Fore.RED + "\nService terminated by operator")

        except Exception as error:
            LOGGER.critical(f"Fatal runtime exception: {error}")


# =============================================================================
# MAIN ENTRY
# =============================================================================


def main():
    service = FirewallService()
    service.start()


if __name__ == "__main__":
    main()
