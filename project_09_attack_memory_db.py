from datetime import datetime, timedelta
from collections import defaultdict, Counter


class AttackEvent:
    def __init__(self, attacker_id, attack_type, severity=1):
        self.attacker_id = attacker_id
        self.attack_type = attack_type
        self.severity = severity
        self.timestamp = datetime.utcnow()


class AttackMemoryDB:
    def __init__(self):
        self.events = []
        self.attacker_stats = defaultdict(list)

    # ---------------- LOG ATTACK ----------------
    def log_attack(self, attacker_id, attack_type, severity=1):
        event = AttackEvent(attacker_id, attack_type, severity)
        self.events.append(event)
        self.attacker_stats[attacker_id].append(event)

    # ---------------- RISK ENGINE ----------------
    def get_attacker_risk(self, attacker_id):
        events = self.attacker_stats.get(attacker_id, [])
        if not events:
            return 0

        risk = 0
        now = datetime.utcnow()

        attack_weights = {
            "login_failed": 5,
            "bruteforce": 20,
            "sql_injection": 25,
            "xss": 20,
            "port_scan": 15,
            "ddos": 30,
        }

        for e in events:
            base = e.severity * 4
            risk += base

            risk += attack_weights.get(e.attack_type, 5)

            # time decay (recent = more dangerous)
            hours = (now - e.timestamp).total_seconds() / 3600
            if hours < 1:
                risk += 15
            elif hours < 6:
                risk += 8
            elif hours < 24:
                risk += 3

        return min(100, risk)

    # ---------------- BEHAVIOR ANALYSIS ----------------
    def detect_attack_chain(self, attacker_id):
        events = self.attacker_stats.get(attacker_id, [])
        chain = [e.attack_type for e in events[-5:]]

        known_chain = ["login_failed", "login_failed", "bruteforce"]

        if len(chain) >= 3 and known_chain == chain[:3]:
            return "BRUTE FORCE ATTACK CHAIN DETECTED"

        return None

    # ---------------- GLOBAL THREAT LEVEL ----------------
    def global_threat_level(self):
        risks = [self.get_attacker_risk(a) for a in self.attacker_stats]

        if not risks:
            return "SAFE"

        avg = sum(risks) / len(risks)

        if avg < 20:
            return "SAFE"
        elif avg < 50:
            return "ELEVATED"
        elif avg < 75:
            return "HIGH"
        else:
            return "CRITICAL"

    # ---------------- TOP ATTACKERS ----------------
    def top_attackers(self, limit=5):
        ranked = []

        for attacker in self.attacker_stats:
            risk = self.get_attacker_risk(attacker)
            ranked.append((attacker, risk))

        return sorted(ranked, key=lambda x: x[1], reverse=True)[:limit]

    # ---------------- FREQUENCY MAP ----------------
    def attack_frequency(self):
        counter = Counter()

        for e in self.events:
            counter[e.attack_type] += 1

        return dict(counter)

    # ---------------- CLEAN OLD DATA ----------------
    def clean_old_records(self, days=7):
        cutoff = datetime.utcnow() - timedelta(days=days)

        self.events = [e for e in self.events if e.timestamp > cutoff]

        self.attacker_stats = defaultdict(list)
        for e in self.events:
            self.attacker_stats[e.attacker_id].append(e)

    # ---------------- REPORT ENGINE ----------------
    def generate_report(self):
        attacker_reports = {}

        for attacker in self.attacker_stats:
            attacker_reports[attacker] = {
                "risk_score": self.get_attacker_risk(attacker),
                "attack_chain": self.detect_attack_chain(attacker),
            }

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "total_events": len(self.events),
            "global_threat_level": self.global_threat_level(),
            "top_attackers": self.top_attackers(),
            "attack_frequency": self.attack_frequency(),
            "attacker_analysis": attacker_reports,
        }


# ---------------- DEMO ----------------
if __name__ == "__main__":
    db = AttackMemoryDB()

    db.log_attack("192.168.1.10", "login_failed", 3)
    db.log_attack("192.168.1.10", "login_failed", 3)
    db.log_attack("192.168.1.10", "bruteforce", 5)
    db.log_attack("192.168.1.10", "sql_injection", 5)

    db.log_attack("10.0.0.5", "login_failed", 2)
    db.log_attack("10.0.0.5", "port_scan", 3)

    db.log_attack("172.16.0.2", "xss", 4)

    print(db.generate_report())
