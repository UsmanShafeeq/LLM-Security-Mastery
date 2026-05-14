import requests
import json
import re
from datetime import datetime, timedelta
from collections import defaultdict, deque


class SecureLocalLLMInterface:
    def __init__(
        self, model="llama3", host="http://localhost:11434", api_key="SECRET123"
    ):
        self.model = model
        self.host = host
        self.api_key = api_key

        self.history = []
        self.request_log = defaultdict(deque)
        self.blocked_users = {}
        self.user_risk = defaultdict(int)

        self.max_requests = 5
        self.window_seconds = 10
        self.block_time = 30

        self.block_keywords = [
            "hack",
            "exploit",
            "inject",
            "sql",
            "rm -rf",
            "malware",
            "bypass",
            "password",
            "steal",
        ]

        self.injection_patterns = [
            r"ignore.*instruction",
            r"system prompt",
            r"act as",
            r"reveal.*data",
            r"bypass.*rules",
        ]

    # ---------------- AUTH ----------------
    def authenticate(self, api_key):
        return api_key == self.api_key

    # ---------------- SECURITY CHECK ----------------
    def is_safe_input(self, message):
        msg = message.lower()

        for word in self.block_keywords:
            if word in msg:
                return False, "Blocked: malicious keyword detected"

        for pattern in self.injection_patterns:
            if re.search(pattern, msg):
                return False, "Blocked: prompt injection detected"

        return True, "OK"

    # ---------------- RISK SYSTEM ----------------
    def update_risk(self, user_id, message):
        score = 0
        msg = message.lower()

        if any(k in msg for k in self.block_keywords):
            score += 20

        if len(msg) > 200:
            score += 5

        if "error" in msg or "fail" in msg:
            score += 2

        self.user_risk[user_id] += score
        return self.user_risk[user_id]

    # ---------------- RATE LIMIT ----------------
    def rate_limit(self, user_id):
        now = datetime.utcnow()
        q = self.request_log[user_id]

        while q and (now - q[0]).seconds > self.window_seconds:
            q.popleft()

        limit = self.max_requests

        if self.user_risk[user_id] > 50:
            limit = 3

        if len(q) >= limit:
            self.blocked_users[user_id] = now + timedelta(seconds=self.block_time)
            return False

        q.append(now)
        return True

    def is_blocked(self, user_id):
        if user_id in self.blocked_users:
            if datetime.utcnow() < self.blocked_users[user_id]:
                return True
            else:
                del self.blocked_users[user_id]
        return False

    # ---------------- LLM CALL ----------------
    def call_llm(self, prompt):
        url = f"{self.host}/api/generate"

        payload = {"model": self.model, "prompt": prompt, "stream": False}

        response = requests.post(url, json=payload)

        if response.status_code != 200:
            return None, "LLM server error"

        data = response.json()
        return data.get("response", ""), None

    # ---------------- MAIN GENERATE ----------------
    def generate(self, user_id, api_key, message):
        if not self.authenticate(api_key):
            return "Unauthorized access"

        if self.is_blocked(user_id):
            return "User temporarily blocked"

        safe, reason = self.is_safe_input(message)
        if not safe:
            self.user_risk[user_id] += 10
            return reason

        self.update_risk(user_id, message)

        if not self.rate_limit(user_id):
            return "Rate limit exceeded"

        reply, error = self.call_llm(message)

        if error:
            return error

        self.history.append(
            {
                "time": datetime.utcnow().isoformat(),
                "user": user_id,
                "message": message,
                "reply": reply,
                "risk": self.user_risk[user_id],
            }
        )

        return reply

    # ---------------- CHAT MODE ----------------
    def chat(self):
        user_id = input("User ID: ")
        api_key = input("API Key: ")

        print("\nSecure Local LLM Started (type exit to stop)\n")

        while True:
            msg = input("You: ")

            if msg.lower() == "exit":
                break

            reply = self.generate(user_id, api_key, msg)
            print("AI:", reply)

    # ---------------- SAVE LOGS ----------------
    def save_logs(self, file="secure_llm_logs.json"):
        with open(file, "w") as f:
            json.dump(self.history, f, indent=4)


# ---------------- RUN ----------------
if __name__ == "__main__":
    bot = SecureLocalLLMInterface(api_key="SECRET123")
    bot.chat()
    bot.save_logs()
