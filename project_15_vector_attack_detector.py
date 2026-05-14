import math
from datetime import datetime
from collections import defaultdict


class VectorAttackDetector:
    def __init__(self):
        self.user_vectors = defaultdict(lambda: [0, 0, 0, 0])
        self.logs = []

    # ---------------- FEATURE VECTOR BUILD ----------------
    def build_vector(self, request):
        """
        Features:
        [failed_logins, injections, requests_count, suspicious_keywords]
        """

        failed_logins = request.get("failed_logins", 0)
        injections = request.get("injections", 0)
        requests = request.get("requests", 0)
        keywords = request.get("suspicious_keywords", 0)

        return [failed_logins, injections, requests, keywords]

    # ---------------- COSINE SIMILARITY ----------------
    def cosine_similarity(self, v1, v2):
        dot = sum(a * b for a, b in zip(v1, v2))
        mag1 = math.sqrt(sum(a * a for a in v1))
        mag2 = math.sqrt(sum(b * b for b in v2))

        if mag1 == 0 or mag2 == 0:
            return 0

        return dot / (mag1 * mag2)

    # ---------------- UPDATE USER VECTOR ----------------
    def update_user(self, user_id, request_data):
        new_vector = self.build_vector(request_data)

        old_vector = self.user_vectors[user_id]

        # simple averaging (behavior learning)
        updated = [(old + new) / 2 for old, new in zip(old_vector, new_vector)]

        self.user_vectors[user_id] = updated

        return updated

    # ---------------- ATTACK DETECTION ----------------
    def detect_attack(self, user_id, request_data):
        vector = self.build_vector(request_data)

        baseline = [0, 0, 0, 0]

        similarity = self.cosine_similarity(vector, baseline)

        # risk score logic
        risk_score = vector[0] * 10 + vector[1] * 25 + vector[2] * 1 + vector[3] * 20

        status = "SAFE"

        if risk_score > 70:
            status = "HIGH RISK"
        elif risk_score > 40:
            status = "MEDIUM RISK"

        if similarity > 0.8:
            status = "ATTACK PATTERN DETECTED"

        log = {
            "time": datetime.utcnow().isoformat(),
            "user": user_id,
            "vector": vector,
            "risk_score": risk_score,
            "similarity": similarity,
            "status": status,
        }

        self.logs.append(log)

        self.update_user(user_id, request_data)

        return log

    # ---------------- BULK ANALYSIS ----------------
    def analyze_bulk(self):
        stats = {
            "total_events": len(self.logs),
            "high_risk": 0,
            "medium_risk": 0,
            "attacks_detected": 0,
        }

        for log in self.logs:
            if log["status"] == "HIGH RISK":
                stats["high_risk"] += 1
            elif log["status"] == "MEDIUM RISK":
                stats["medium_risk"] += 1
            elif "ATTACK" in log["status"]:
                stats["attacks_detected"] += 1

        return stats

    # ---------------- CHAT SIMULATION ----------------
    def simulate(self):
        print("\nVector Attack Detector Started\n")

        while True:
            user = input("User ID: ")

            if user == "exit":
                break

            request = {
                "failed_logins": int(input("Failed logins: ")),
                "injections": int(input("Injections: ")),
                "requests": int(input("Requests: ")),
                "suspicious_keywords": int(input("Suspicious keywords: ")),
            }

            result = self.detect_attack(user, request)

            print("\nDETECTION RESULT:")
            print(result)
            print("-" * 50)


# ---------------- RUN ----------------
if __name__ == "__main__":
    detector = VectorAttackDetector()
    detector.simulate()
