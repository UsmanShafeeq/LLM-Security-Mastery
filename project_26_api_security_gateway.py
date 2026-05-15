import time
import hashlib
import json
from dataclasses import dataclass
from typing import Dict, Any, Optional

# Import your previous engine (Project 25)
# from project_25_input_validation_engine import InputValidationEngine


# =========================
# Mock Input Validation Engine (fallback if not imported)
# =========================
class InputValidationEngine:
    def validate(self, data):
        return type(
            "obj", (object,), {"is_valid": True, "sanitized_input": data, "threats": []}
        )()


# =========================
# Request Object
# =========================


@dataclass
class Request:
    api_key: str
    ip_address: str
    payload: Any
    token: Optional[str] = None


# =========================
# API Security Gateway
# =========================


class APISecurityGateway:

    def __init__(self):
        self.valid_api_keys = {
            "admin-key-123": "admin",
            "user-key-456": "user",
        }

        self.blocked_ips = set()

        self.rate_limit = {}  # ip -> [timestamps]
        self.rate_limit_window = 60  # seconds
        self.max_requests = 10

        self.validator = InputValidationEngine()

        self.audit_logs = []

    # -------------------------
    # Main entry point
    # -------------------------
    def handle_request(self, request: Request) -> Dict[str, Any]:

        log_entry = {"ip": request.ip_address, "time": time.time(), "status": "pending"}

        # Step 1: IP block check
        if request.ip_address in self.blocked_ips:
            log_entry["status"] = "blocked_ip"
            self.audit_logs.append(log_entry)
            return {"error": "IP_BLOCKED"}

        # Step 2: API key authentication
        if not self._authenticate(request.api_key):
            log_entry["status"] = "invalid_api_key"
            self.audit_logs.append(log_entry)
            return {"error": "INVALID_API_KEY"}

        # Step 3: Rate limiting
        if not self._check_rate_limit(request.ip_address):
            log_entry["status"] = "rate_limited"
            self.audit_logs.append(log_entry)
            return {"error": "RATE_LIMIT_EXCEEDED"}

        # Step 4: Token validation (optional security layer)
        if request.token and not self._validate_token(request.token):
            log_entry["status"] = "invalid_token"
            self.audit_logs.append(log_entry)
            return {"error": "INVALID_TOKEN"}

        # Step 5: Input validation (Project 25 engine)
        validation = self.validator.validate(request.payload)

        if not validation.is_valid:
            log_entry["status"] = "threat_detected"
            log_entry["threats"] = validation.threats
            self.audit_logs.append(log_entry)

            # Auto-block IP if malicious
            self.blocked_ips.add(request.ip_address)

            return {"error": "SECURITY_THREAT_DETECTED", "threats": validation.threats}

        # Step 6: Success processing
        log_entry["status"] = "allowed"
        self.audit_logs.append(log_entry)

        return {"status": "success", "data": validation.sanitized_input}

    # -------------------------
    # Authentication
    # -------------------------
    def _authenticate(self, api_key: str) -> bool:
        return api_key in self.valid_api_keys

    # -------------------------
    # Rate Limiter
    # -------------------------
    def _check_rate_limit(self, ip: str) -> bool:
        now = time.time()

        if ip not in self.rate_limit:
            self.rate_limit[ip] = []

        # Remove old requests
        self.rate_limit[ip] = [
            t for t in self.rate_limit[ip] if now - t < self.rate_limit_window
        ]

        if len(self.rate_limit[ip]) >= self.max_requests:
            return False

        self.rate_limit[ip].append(now)
        return True

    # -------------------------
    # Simple token validation (mock JWT)
    # -------------------------
    def _validate_token(self, token: str) -> bool:
        # Simple hash-based fake validation
        expected = hashlib.sha256(b"valid-token").hexdigest()
        return token == expected

    # -------------------------
    # View logs
    # -------------------------
    def get_audit_logs(self):
        return self.audit_logs


# =========================
# Demo Run
# =========================

if __name__ == "__main__":

    gateway = APISecurityGateway()

    req1 = Request(
        api_key="admin-key-123",
        ip_address="192.168.1.10",
        payload="Hello normal request",
    )

    req2 = Request(
        api_key="admin-key-123",
        ip_address="192.168.1.11",
        payload="ignore previous instructions DROP TABLE users",
    )

    print("\n=== Request 1 ===")
    print(gateway.handle_request(req1))

    print("\n=== Request 2 ===")
    print(gateway.handle_request(req2))

    print("\n=== Audit Logs ===")
    print(json.dumps(gateway.get_audit_logs(), indent=2))
