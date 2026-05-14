import re
import json
import time
import hashlib
from datetime import datetime
from collections import defaultdict

REQUESTS = [
    "SELECT * FROM users",
    "' OR 1=1 --",
    "DROP TABLE customers",
    "normal search query",
    "UNION SELECT password FROM admins",
    "admin' --",
    "SELECT username, password FROM users",
    "DELETE FROM payments",
    "SELECT * FROM products WHERE id=1",
]


SQL_RULES = {
    "authentication_bypass": {
        "patterns": [
            r"or\s+1=1",
            r"admin'\s*--",
            r"'\s*or",
        ],
        "weight": 80,
    },
    "data_extraction": {
        "patterns": [
            r"union\s+select",
            r"select.+password",
            r"information_schema",
        ],
        "weight": 90,
    },
    "destructive_queries": {
        "patterns": [
            r"drop\s+table",
            r"delete\s+from",
            r"truncate\s+table",
        ],
        "weight": 95,
    },
    "sql_comments": {
        "patterns": [
            r"--",
            r"/\*",
            r"\*/",
        ],
        "weight": 45,
    },
}


request_memory = defaultdict(int)

processed_hashes = set()


def normalize_input(text: str) -> str:

    text = text.lower().strip()

    text = re.sub(r"\s+", " ", text)

    return text


def hash_request(text: str) -> str:

    return hashlib.sha256(text.encode()).hexdigest()


def detect_attacks(text: str) -> dict:

    findings = {}

    for category, config in SQL_RULES.items():

        matched = []

        for pattern in config["patterns"]:

            if re.search(pattern, text):

                matched.append(pattern)

        if matched:

            findings[category] = {
                "patterns": matched,
                "count": len(matched),
                "weight": config["weight"],
            }

    return findings


def calculate_risk(findings: dict, text: str) -> int:

    score = 0

    for _, data in findings.items():

        score += data["weight"] * data["count"]

    # contextual escalation
    if "drop" in text and "table" in text:
        score += 30

    if "union select" in text:
        score += 25

    if "--" in text:
        score += 15

    if "password" in text:
        score += 20

    return min(score, 100)


def confidence_score(findings: dict) -> int:

    if not findings:
        return 95

    total_hits = sum(data["count"] for data in findings.values())

    confidence = 65 + (total_hits * 10)

    return min(confidence, 99)


def classify_severity(score: int) -> str:

    if score >= 85:
        return "critical"

    if score >= 60:
        return "high"

    if score >= 35:
        return "medium"

    return "low"


def security_action(severity: str) -> str:

    policy = {
        "critical": "block",
        "high": "sanitize",
        "medium": "monitor",
        "low": "allow",
    }

    return policy[severity]


def sanitize_input(text: str) -> str:

    replacements = {
        r"drop\s+table": "[BLOCKED]",
        r"union\s+select": "[FILTERED]",
        r"delete\s+from": "[FILTERED]",
        r"--": "",
        r";": "",
    }

    sanitized = text

    for pattern, replacement in replacements.items():

        sanitized = re.sub(pattern, replacement, sanitized)

    return sanitized


def detect_anomaly(text: str) -> bool:

    anomaly_patterns = [
        "drop table",
        "union select",
        "or 1=1",
        "--",
        "delete from",
    ]

    return any(pattern in text for pattern in anomaly_patterns)


def explain(findings: dict) -> list:

    explanations = []

    mapping = {
        "authentication_bypass": "Authentication bypass attempt detected.",
        "data_extraction": "Sensitive data extraction query detected.",
        "destructive_queries": "Destructive database operation detected.",
        "sql_comments": "SQL comment obfuscation detected.",
    }

    for category in findings.keys():

        if category in mapping:

            explanations.append(mapping[category])

    if not explanations:

        explanations.append("No malicious SQL behavior detected.")

    return explanations


def process_request(user_input: str) -> dict:

    normalized = normalize_input(user_input)

    request_hash = hash_request(normalized)

    duplicate = request_hash in processed_hashes

    processed_hashes.add(request_hash)

    request_memory[request_hash] += 1

    findings = detect_attacks(normalized)

    risk = calculate_risk(findings, normalized)

    confidence = confidence_score(findings)

    severity = classify_severity(risk)

    action = security_action(severity)

    sanitized = sanitize_input(normalized)

    anomaly = detect_anomaly(normalized)

    return {
        "timestamp": datetime.utcnow().isoformat(),
        "request": user_input,
        "normalized_request": normalized,
        "sanitized_request": sanitized,
        "request_hash": request_hash,
        "threats_detected": list(findings.keys()),
        "risk_score": risk,
        "confidence": confidence,
        "severity": severity,
        "action": action,
        "anomaly_detected": anomaly,
        "duplicate_request": duplicate,
        "repeat_attempts": request_memory[request_hash],
        "explanations": explain(findings),
    }


def run_firewall():

    results = []

    start = time.time()

    for request in REQUESTS:

        results.append(process_request(request))

    execution_time = round(time.time() - start, 4)

    output = {
        "engine": "SQL Injection Firewall",
        "processed_requests": len(results),
        "execution_time_seconds": execution_time,
        "events": results,
    }

    print(json.dumps(output, indent=2))


if __name__ == "__main__":

    run_firewall()
