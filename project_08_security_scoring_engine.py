from datetime import datetime, timedelta


class SecurityEvent:
    def __init__(self, event_type, description, severity=1):
        self.timestamp = datetime.utcnow()
        self.event_type = event_type
        self.description = description
        self.severity = severity


class SecurityScoringEngine:
    def __init__(self):
        self.events = []

    def add_event(self, event_type, description, severity=1):
        self.events.append(SecurityEvent(event_type, description, severity))

    def calculate_scores(self):
        risk = 0
        trust = 100

        keyword_weights = {
            "failed": 10,
            "unauthorized": 15,
            "attack": 20,
            "breach": 25,
            "hack": 20,
            "malware": 25,
            "exploit": 20,
            "inject": 15,
        }

        now = datetime.utcnow()

        for e in self.events:
            text = (e.event_type + " " + e.description).lower()

            # base severity impact
            risk += e.severity * 4

            # keyword scoring
            for k, w in keyword_weights.items():
                if k in text:
                    risk += w

            # time decay logic (recent events more dangerous)
            minutes_old = (now - e.timestamp).total_seconds() / 60
            if minutes_old < 10:
                risk += 5
            elif minutes_old < 30:
                risk += 2

            # special rules
            if "login" in text and "failed" in text:
                risk += 12

            if "transaction" in text and e.severity >= 4:
                risk += 18

            if "success" in text:
                trust += 1

        risk = min(100, risk)
        trust = max(0, min(100, trust - risk // 3))

        return risk, trust

    def detect_anomalies(self):
        anomalies = []

        # repeated attack detection
        for i in range(2, len(self.events)):
            a = self.events[i - 2]
            b = self.events[i - 1]
            c = self.events[i]

            if a.event_type == b.event_type == c.event_type == "login_failed":
                anomalies.append("Brute force attack pattern detected")

        # burst activity detection
        recent = [
            e for e in self.events if (datetime.utcnow() - e.timestamp).seconds < 60
        ]

        if len(recent) >= 5:
            anomalies.append("High frequency activity burst detected")

        return anomalies

    def threat_level(self, risk_score):
        if risk_score < 20:
            return "LOW"
        elif risk_score < 50:
            return "MEDIUM"
        elif risk_score < 80:
            return "HIGH"
        else:
            return "CRITICAL"

    def generate_report(self):
        risk, trust = self.calculate_scores()
        anomalies = self.detect_anomalies()

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "total_events": len(self.events),
            "risk_score": risk,
            "trust_score": trust,
            "threat_level": self.threat_level(risk),
            "anomalies": anomalies,
            "status": "UNSAFE" if risk > 70 else "SAFE",
        }


# ---------------- DEMO ----------------
if __name__ == "__main__":
    engine = SecurityScoringEngine()

    engine.add_event("login_success", "User login successful", 1)
    engine.add_event("login_failed", "Failed login attempt", 3)
    engine.add_event("login_failed", "Failed login attempt", 3)
    engine.add_event("admin_access", "Admin panel accessed", 4)
    engine.add_event("transaction", "Large transaction detected", 5)
    engine.add_event("file_access", "Unauthorized file access", 4)

    report = engine.generate_report()

    print(report)
