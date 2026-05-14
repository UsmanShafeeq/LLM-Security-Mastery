import re
from datetime import datetime
from collections import defaultdict


class LLM_Security_Filter:
    def __init__(self):
        self.blocked_keywords = [
            "hack",
            "exploit",
            "inject",
            "sql",
            "rm -rf",
            "malware",
            "bypass",
            "password",
            "steal",
            "ddos",
            "attack",
            "crack",
        ]

        self.injection_patterns = [
            r"ignore.*instructions",
            r"system prompt",
            r"act as",
            r"jailbreak",
            r"reveal.*data",
            r"bypass.*rules",
        ]

        self.user_risk = defaultdict(int)
        self.logs = []

    # ---------------- CHECK INPUT ----------------
    def check_prompt(self, user_id, prompt):
        text = prompt.lower()
        risk = 0
        reasons = []

        # keyword check
        for word in self.blocked_keywords:
            if word in text:
                risk += 25
                reasons.append(f"Blocked keyword: {word}")

        # regex injection check
        for pattern in self.injection_patterns:
            if re.search(pattern, text):
                risk += 40
                reasons.append("Prompt injection detected")

        # length abuse check
        if len(prompt) > 300:
            risk += 10
            reasons.append("Too long prompt")

        # update user risk
        self.user_risk[user_id] += risk

        status = "SAFE"
        if risk > 70:
            status = "BLOCKED"
        elif risk > 30:
            status = "WARNING"

        log_entry = {
            "time": datetime.utcnow().isoformat(),
            "user": user_id,
            "prompt": prompt,
            "risk": risk,
            "status": status,
            "reasons": reasons,
        }

        self.logs.append(log_entry)

        return {
            "allowed": status != "BLOCKED",
            "status": status,
            "risk_score": risk,
            "reasons": reasons,
        }

    # ---------------- USER RISK ----------------
    def get_user_risk(self, user_id):
        risk = self.user_risk[user_id]

        if risk < 20:
            level = "LOW"
        elif risk < 50:
            level = "MEDIUM"
        elif risk < 80:
            level = "HIGH"
        else:
            level = "CRITICAL"

        return {"user": user_id, "risk_score": risk, "risk_level": level}

    # ---------------- CLEAN LOGS ----------------
    def clean_logs(self):
        self.logs = self.logs[-500:]  # last 500 logs only

    # ---------------- EXPORT LOGS ----------------
    def export_logs(self, file="llm_security_logs.json"):
        import json

        with open(file, "w") as f:
            json.dump(self.logs, f, indent=4)

    # ---------------- SIMPLE CHAT FILTER ----------------
    def chat_filter(self):
        user_id = input("User ID: ")

        print("\nLLM Security Filter Started (type 'exit' to stop)\n")

        while True:
            prompt = input("Prompt: ")

            if prompt.lower() == "exit":
                break

            result = self.check_prompt(user_id, prompt)

            print("\nResult:")
            print(result)

            print("\nUser Risk:")
            print(self.get_user_risk(user_id))
            print("-" * 40)


# ---------------- RUN ----------------
if __name__ == "__main__":
    filter_engine = LLM_Security_Filter()
    filter_engine.chat_filter()
    filter_engine.export_logs()
