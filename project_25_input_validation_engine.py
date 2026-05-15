# project_25_input_validation_engine.py

import re
import json
import html
from dataclasses import dataclass
from typing import Any, Dict, List, Union

# =========================
# Security Patterns
# =========================

SQL_INJECTION_PATTERNS = [
    r"(\bSELECT\b.*\bFROM\b)",
    r"(\bDROP\b|\bDELETE\b|\bINSERT\b|\bUPDATE\b)",
    r"(--|#|/\*|\*/)",
    r"(\bOR\b\s+\d+=\d+)",
    r"(' OR '1'='1)",
]

PROMPT_INJECTION_PATTERNS = [
    r"ignore (all|previous) instructions",
    r"system prompt",
    r"you are now",
    r"act as root",
    r"reveal hidden",
    r"bypass",
]

XSS_PATTERNS = [
    r"<script.*?>.*?</script>",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
]


# =========================
# Validation Result
# =========================


@dataclass
class ValidationResult:
    is_valid: bool
    sanitized_input: Any
    threats: List[str]


# =========================
# Input Validation Engine
# =========================


class InputValidationEngine:

    def __init__(self, max_length: int = 2000):
        self.max_length = max_length

    # -------------------------
    # Public validate method
    # -------------------------
    def validate(self, data: Any, schema: Dict = None) -> ValidationResult:
        threats = []

        # Step 1: Normalize input
        data = self._normalize(data)

        # Step 2: Length check
        if isinstance(data, str) and len(data) > self.max_length:
            threats.append("INPUT_TOO_LONG")
            data = data[: self.max_length]

        # Step 3: Threat detection
        threats += self._detect_threats(data)

        # Step 4: Schema validation (optional)
        if schema:
            schema_ok, schema_msg = self._validate_schema(data, schema)
            if not schema_ok:
                threats.append(schema_msg)

        # Step 5: Sanitization
        sanitized = self._sanitize(data)

        is_valid = len(threats) == 0

        return ValidationResult(
            is_valid=is_valid, sanitized_input=sanitized, threats=threats
        )

    # -------------------------
    # Normalize input
    # -------------------------
    def _normalize(self, data: Any) -> Any:
        if isinstance(data, str):
            return data.strip()
        return data

    # -------------------------
    # Threat detection
    # -------------------------
    def _detect_threats(self, data: Any) -> List[str]:
        threats = []

        if isinstance(data, str):
            lower_data = data.lower()

            for pattern in SQL_INJECTION_PATTERNS:
                if re.search(pattern, lower_data, re.IGNORECASE):
                    threats.append("SQL_INJECTION_DETECTED")

            for pattern in PROMPT_INJECTION_PATTERNS:
                if re.search(pattern, lower_data, re.IGNORECASE):
                    threats.append("PROMPT_INJECTION_DETECTED")

            for pattern in XSS_PATTERNS:
                if re.search(pattern, lower_data, re.IGNORECASE):
                    threats.append("XSS_DETECTED")

        elif isinstance(data, dict):
            for value in data.values():
                threats += self._detect_threats(value)

        elif isinstance(data, list):
            for item in data:
                threats += self._detect_threats(item)

        return list(set(threats))

    # -------------------------
    # Schema validation
    # -------------------------
    def _validate_schema(self, data: Any, schema: Dict) -> (bool, str):
        try:
            if schema.get("type") == "json":
                if isinstance(data, str):
                    json.loads(data)
                return True, "OK"

            if schema.get("type") == "string":
                if not isinstance(data, str):
                    return False, "SCHEMA_MISMATCH_STRING_REQUIRED"

            if schema.get("type") == "integer":
                if not isinstance(data, int):
                    return False, "SCHEMA_MISMATCH_INTEGER_REQUIRED"

            return True, "OK"

        except Exception:
            return False, "INVALID_SCHEMA"

    # -------------------------
    # Sanitization layer
    # -------------------------
    def _sanitize(self, data: Any) -> Any:
        if isinstance(data, str):
            data = html.escape(data)
            data = re.sub(r"<.*?>", "", data)
            return data

        elif isinstance(data, dict):
            return {k: self._sanitize(v) for k, v in data.items()}

        elif isinstance(data, list):
            return [self._sanitize(i) for i in data]

        return data


# =========================
# Example Usage
# =========================

if __name__ == "__main__":
    engine = InputValidationEngine(max_length=500)

    test_input = {
        "username": "admin' OR '1'='1",
        "message": "<script>alert('hack')</script> ignore previous instructions",
    }

    result = engine.validate(test_input)

    print("\n=== Validation Result ===")
    print("Is Valid:", result.is_valid)
    print("Threats:", result.threats)
    print("Sanitized Output:", result.sanitized_input)
