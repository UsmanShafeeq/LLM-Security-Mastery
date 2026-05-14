import re
import json
from datetime import datetime
from collections import defaultdict, Counter

logs = [
    "User login successful from 192.168.1.10",
    "FAILED login attempt multiple times from unknown IP",
    "FAILED login attempt multiple times from unknown IP",
    "SQL INJECTION DROP TABLE users WHERE 1=1",
    "Prompt injection jailbreak ignore previous instructions",
    "Normal API request to /weather endpoint",
]


class Core:

    def __init__(self):

        self.threats = {
            "prompt_injection": (
                ["ignore previous", "jailbreak", "override system"],
                65,
            ),
            "sql_injection": (["sql", "drop table", "1=1", "insert"], 75),
            "bruteforce": (["failed login", "multiple attempts", "unknown ip"], 45),
            "exfiltration": (["root", "admin", "sensitive"], 60),
        }

        self.graph = defaultdict(Counter)
        self.freq = Counter()

    def norm(self, s):
        s = s.lower()
        return re.sub(r"\d{1,3}(\.\d{1,3}){3}", "<ip>", s)

    def detect(self, s):

        out = {}

        for k, (keys, w) in self.threats.items():

            m = sum(1 for x in keys if x in s)

            if m:
                out[k] = (m, w)

        return out

    def score(self, s, th, ip):

        base = sum(m * w for m, w in th.values())

        self.freq[ip] += 1
        base += self.freq[ip] ** 1.4

        if "failed login" in s:
            base += 20

        if "drop table" in s:
            base += 30

        if "<ip>" in s:
            base += 25

        return min(int(base), 100)

    def level(self, sc):

        return (
            "CRITICAL"
            if sc >= 85
            else "HIGH" if sc >= 60 else "MEDIUM" if sc >= 35 else "LOW"
        )

    def edge(self, ip, th):

        for k in th:
            self.graph[ip][k] += 1

    def explain(self, th):

        if "prompt_injection" in th:
            return "LLM manipulation attempt"

        if "sql_injection" in th:
            return "DB attack chain detected"

        if "bruteforce" in th:
            return "Auth attack pattern"

        return "normal"

    def act(self, lvl):

        return {
            "CRITICAL": "BLOCK",
            "HIGH": "RATE_LIMIT",
            "MEDIUM": "MONITOR",
            "LOW": "ALLOW",
        }[lvl]

    def run(self, logs):

        out = []

        for l in logs:

            c = self.norm(l)
            ip = "192.168.1.10" if "<ip>" in c else "unknown"

            th = self.detect(c)

            self.edge(ip, th)

            sc = self.score(c, th, ip)
            lvl = self.level(sc)

            keys = list(th.keys())

            out.append(
                {
                    "ts": datetime.utcnow().isoformat(),
                    "log": l,
                    "clean": c,
                    "ip": ip,
                    "threats": keys,
                    "score": sc,
                    "level": lvl,
                    "action": self.act(lvl),
                    "reason": self.explain(keys),
                }
            )

        return {
            "events": out,
            "graph": {k: dict(v) for k, v in self.graph.items()},
            "frequency": dict(self.freq),
        }


if __name__ == "__main__":

    core = Core()
    print(json.dumps(core.run(logs), indent=2))
