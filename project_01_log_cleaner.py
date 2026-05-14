import re
import json
from datetime import datetime
from collections import defaultdict, Counter

logs = [
    "User LOGIN SUCCESS from 192.168.1.10",
    "FAILED login attempt from 10.0.0.5",
    "SQL INJECTION attempt DROP TABLE users",
    "Multiple SSH failed login attempts from unknown IP",
    "Normal API request /weather endpoint",
]


class Engine:

    def __init__(self):

        self.rules = {
            "injection": ["sql", "drop table", "insert", "select", "or 1=1"],
            "auth_attack": ["failed login", "ssh", "multiple attempts"],
            "prompt_abuse": ["ignore", "override", "jailbreak"],
            "recon": ["unknown", "admin", "root", "<ip>"],
        }

        self.counter = Counter()
        self.history = []

    def norm(self, s):

        s = s.lower()
        s = re.sub(r"\d{1,3}(\.\d{1,3}){3}", "<ip>", s)
        return s

    def match(self, s):

        hits = []

        for k, v in self.rules.items():

            if any(x in s for x in v):
                hits.append(k)

        return hits

    def score(self, s, hits):

        base = len(hits) * 30

        if "failed" in s and "login" in s:
            base += 15

        if "ssh" in s:
            base += 10

        if "<ip>" in s and "unknown" in s:
            base += 20

        return min(base, 100)

    def level(self, score):

        if score >= 80:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 30:
            return "MEDIUM"
        return "LOW"

    def anomaly(self, s):

        keys = ["root", "admin", "drop", "unknown", "jailbreak"]

        return any(k in s for k in keys)

    def action(self, lvl):

        return {
            "CRITICAL": "BLOCK",
            "HIGH": "RATE_LIMIT",
            "MEDIUM": "MONITOR",
            "LOW": "ALLOW",
        }[lvl]

    def process(self, logs):

        out = []

        for l in logs:

            c = self.norm(l)
            h = self.match(c)
            sc = self.score(c, h)
            lv = self.level(sc)

            item = {
                "ts": datetime.utcnow().isoformat(),
                "log": l,
                "clean": c,
                "hits": h,
                "score": sc,
                "level": lv,
                "anomaly": self.anomaly(c),
                "action": self.action(lv),
            }

            self.history.append(item)
            self.counter.update(h)

            out.append(item)

        return out


if __name__ == "__main__":

    engine = Engine()

    result = engine.process(logs)

    print(json.dumps(result, indent=2))
