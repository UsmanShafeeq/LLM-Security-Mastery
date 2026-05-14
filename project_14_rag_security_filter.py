import re
import json
from datetime import datetime
from collections import defaultdict


class RAGSecurityFilter:
    def __init__(self):
        # 🔐 Security rules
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
            "attack",
        ]

        self.injection_patterns = [
            r"ignore.*instructions",
            r"system prompt",
            r"act as",
            r"jailbreak",
            r"bypass.*rules",
        ]

        # 📚 Simple knowledge base (RAG part)
        self.knowledge_base = [
            {
                "title": "Python Basics",
                "content": "Python ek programming language hai jo simple aur powerful hai.",
            },
            {
                "title": "AI Security",
                "content": "AI systems ko prompt injection attacks se bachana zaroori hota hai.",
            },
            {
                "title": "RAG System",
                "content": "RAG ka matlab hai AI jo external documents se knowledge leta hai.",
            },
            {
                "title": "Cyber Security",
                "content": "Cyber security systems networks ko attacks se protect karte hain.",
            },
        ]

        self.logs = []
        self.user_risk = defaultdict(int)

    # ---------------- SECURITY CHECK ----------------
    def is_safe(self, user_id, query):
        text = query.lower()
        risk = 0
        reasons = []

        for word in self.block_keywords:
            if word in text:
                risk += 30
                reasons.append(f"Blocked keyword: {word}")

        for pattern in self.injection_patterns:
            if re.search(pattern, text):
                risk += 50
                reasons.append("Prompt injection detected")

        self.user_risk[user_id] += risk

        allowed = risk < 60

        return {"allowed": allowed, "risk": risk, "reasons": reasons}

    # ---------------- RAG SEARCH ----------------
    def retrieve_docs(self, query):
        query = query.lower()
        results = []

        for doc in self.knowledge_base:
            if any(
                word in doc["content"].lower() or word in doc["title"].lower()
                for word in query.split()
            ):
                results.append(doc)

        return results if results else self.knowledge_base[:1]

    # ---------------- COMBINE CONTEXT ----------------
    def build_context(self, docs):
        context = "\n".join([f"{d['title']}: {d['content']}" for d in docs])
        return context

    # ---------------- PROCESS QUERY ----------------
    def process_query(self, user_id, query):
        security = self.is_safe(user_id, query)

        log_entry = {
            "time": datetime.utcnow().isoformat(),
            "user": user_id,
            "query": query,
            "risk": security["risk"],
            "allowed": security["allowed"],
            "reasons": security["reasons"],
        }

        self.logs.append(log_entry)

        if not security["allowed"]:
            return {
                "status": "BLOCKED",
                "message": "Query unsafe hai, process nahi ho sakta",
                "reasons": security["reasons"],
            }

        docs = self.retrieve_docs(query)
        context = self.build_context(docs)

        return {"status": "SAFE", "context": context, "retrieved_docs": docs}

    # ---------------- USER RISK ----------------
    def get_risk_level(self, user_id):
        risk = self.user_risk[user_id]

        if risk < 30:
            level = "LOW"
        elif risk < 70:
            level = "MEDIUM"
        else:
            level = "HIGH"

        return {"user": user_id, "risk_score": risk, "risk_level": level}

    # ---------------- CHAT MODE ----------------
    def chat(self):
        user_id = input("User ID: ")

        print("\nRAG Security System Started (type exit to stop)\n")

        while True:
            query = input("Query: ")

            if query.lower() == "exit":
                break

            result = self.process_query(user_id, query)

            print("\nRESULT:")
            print(json.dumps(result, indent=4))

            print("\nUSER RISK:")
            print(self.get_risk_level(user_id))
            print("-" * 50)

    # ---------------- EXPORT LOGS ----------------
    def export_logs(self, file="rag_security_logs.json"):
        with open(file, "w") as f:
            json.dump(self.logs, f, indent=4)


# ---------------- RUN ----------------
if __name__ == "__main__":
    engine = RAGSecurityFilter()
    engine.chat()
    engine.export_logs()
