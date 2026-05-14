import requests
import json
import re
from datetime import datetime, timedelta
from collections import defaultdict, deque


class SecureOllamaChatbot:
    def __init__(self, model="llama3", host="http://localhost:11434", api_key="1234"):
        self.model = model
        self.host = host
        self.api_key = api_key

        self.chat_history = []
        self.request_log = defaultdict(deque)
        self.blocked_users = {}
        self.user_risk = defaultdict(int)

        self.block_keywords = [
            "hack",
            "exploit",
            "inject",
            "sql",
            "rm -rf",
            "malware",
            "bypass",
            "password crack",
        ]

        self.max_requests = 5
        self.window_seconds = 10
        self.block_time = 30

    # ---------------- AUTH CHECK ----------------
    def is_authorized(self, api_key):
        return api_key == self.api_key

    # ---------------- PROMPT SECURITY ----------------
    def is_safe_input(self, message):
        msg = message.lower()

        # keyword check
        for word in self.block_keywords:
            if word in msg:
                return False, "Blocked: malicious keyword detected"

        # injection pattern detection
        patterns = [
            r"ignore.*instruction",
            r"act as",
            r"system prompt",
            r"reveal.*data",
        ]

        for p in patterns:
            if re.search(p, msg):
                return False, "Blocked: prompt injection detected"

        return True, "OK"

    # ---------------- RISK SCORING ----------------
    def update_risk(self, user_id, message):
        score = 0
        msg = message.lower()

        if any(k in msg for k in self.block_keywords):
            score += 20

        if len(msg) > 200:
            score += 5

        if "error" in msg:
            score += 2

        self.user_risk[user_id] += score

        return self.user_risk[user_id]

    # ---------------- THREAT LEVEL ----------------
    def get_threat_level(self, user_id):
        score = self.user_risk[user_id]

        if score < 20:
            return "LOW"
        elif score < 50:
            return "MEDIUM"
        elif score < 80:
            return "HIGH"
        else:
            return "CRITICAL"

    # ---------------- RATE LIMIT ----------------
    def rate_limit(self, user_id):
        now = datetime.utcnow()
        q = self.request_log[user_id]

        while q and (now - q[0]).seconds > self.window_seconds:
            q.popleft()

        limit = self.max_requests

        # adaptive limit (risky users get stricter limit)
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

    # ---------------- SEND MESSAGE ----------------
    def send_message(self, user_id, api_key, message):

        if not self.is_authorized(api_key):
            return "Unauthorized access denied"

        if self.is_blocked(user_id):
            return "User temporarily blocked"

        safe, reason = self.is_safe_input(message)
        if not safe:
            self.user_risk[user_id] += 10
            return reason

        self.update_risk(user_id, message)

        if not self.rate_limit(user_id):
            return "Rate limit exceeded"

        url = f"{self.host}/api/generate"

        payload = {"model": self.model, "prompt": message, "stream": False}

        try:
            response = requests.post(url, json=payload)

            if response.status_code != 200:
                return "Ollama server error"

            reply = response.json().get("response", "")

            self.chat_history.append(
                {
                    "time": datetime.utcnow().isoformat(),
                    "user": user_id,
                    "message": message,
                    "reply": reply,
                    "risk_score": self.user_risk[user_id],
                    "threat_level": self.get_threat_level(user_id),
                }
            )

            return reply

        except Exception as e:
            return f"System error: {str(e)}"

    # ---------------- CHAT LOOP ----------------
    def chat(self):
        user_id = input("User ID: ")
        api_key = input("API Key: ")

        print("\nSecure AI Chatbot Started\n")

        while True:
            msg = input("You: ")

            if msg.lower() == "exit":
                break

            reply = self.send_message(user_id, api_key, msg)
            print("Bot:", reply)

    # ---------------- SAVE LOGS ----------------
    def save_logs(self, file="secure_chat_logs.json"):
        with open(file, "w") as f:
            json.dump(self.chat_history, f, indent=4)


# ---------------- RUN ----------------
if __name__ == "__main__":
    bot = SecureOllamaChatbot(api_key="MY_SECRET_KEY")
    bot.chat()
    bot.save_logs()
