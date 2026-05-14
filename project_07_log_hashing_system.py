import hashlib
import hmac
import json
from datetime import datetime


class SecureLogEntry:
    def __init__(self, index, timestamp, data, previous_hash, secret_key):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.secret_key = secret_key
        self.current_hash = self.compute_hash()

    def compute_hash(self):
        message = f"{self.index}{self.timestamp}{self.data}{self.previous_hash}"
        return hmac.new(
            self.secret_key.encode(), message.encode(), hashlib.sha256
        ).hexdigest()

    def to_dict(self):
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "current_hash": self.current_hash,
        }


class SecureLogHashSystem:
    def __init__(self, secret_key):
        self.chain = []
        self.secret_key = secret_key

    def add_entry(self, data):
        index = len(self.chain)
        timestamp = datetime.utcnow().isoformat()
        previous_hash = self.chain[-1].current_hash if self.chain else "0"

        entry = SecureLogEntry(index, timestamp, data, previous_hash, self.secret_key)

        self.chain.append(entry)

    def verify_chain(self):
        broken_links = []
        tampered = []

        for i, entry in enumerate(self.chain):
            if entry.current_hash != entry.compute_hash():
                tampered.append(i)

            if i > 0 and entry.previous_hash != self.chain[i - 1].current_hash:
                broken_links.append(i)

        integrity = 100 - (len(tampered) + len(broken_links)) * 10
        integrity = max(0, integrity)

        return {
            "valid": len(tampered) == 0 and len(broken_links) == 0,
            "tampered_entries": tampered,
            "broken_links": broken_links,
            "integrity_score": integrity,
        }

    def to_json(self, file_path):
        data = {
            "created_at": datetime.utcnow().isoformat(),
            "chain": [entry.to_dict() for entry in self.chain],
        }

        with open(file_path, "w") as f:
            json.dump(data, f, indent=4)

    def load_json(self, file_path):
        self.chain = []

        with open(file_path, "r") as f:
            data = json.load(f)

        for item in data["chain"]:
            entry = SecureLogEntry(
                item["index"],
                item["timestamp"],
                item["data"],
                item["previous_hash"],
                self.secret_key,
            )
            entry.current_hash = item["current_hash"]
            self.chain.append(entry)

    def search(self, keyword):
        return [
            entry.to_dict()
            for entry in self.chain
            if keyword.lower() in entry.data.lower()
        ]

    def print_chain(self):
        for entry in self.chain:
            print(entry.to_dict())


if __name__ == "__main__":
    log_system = SecureLogHashSystem("MY_SUPER_SECRET_KEY")

    log_system.add_entry("System initialized")
    log_system.add_entry("User admin logged in")
    log_system.add_entry("Database backup completed")
    log_system.add_entry("File deleted by user")

    log_system.print_chain()

    print(log_system.verify_chain())

    print(log_system.search("user"))

    log_system.to_json("secure_log_chain.json")
