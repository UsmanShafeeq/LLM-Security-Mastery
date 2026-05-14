from datetime import datetime, timedelta
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, max_requests=5, window_seconds=10, block_seconds=30):
        self.max_requests = max_requests
        self.window = timedelta(seconds=window_seconds)
        self.block_duration = timedelta(seconds=block_seconds)

        self.requests = defaultdict(deque)
        self.blocked_until = {}

    def is_blocked(self, user_id):
        if user_id in self.blocked_until:
            if datetime.utcnow() < self.blocked_until[user_id]:
                return True
            else:
                del self.blocked_until[user_id]
        return False

    def add_request(self, user_id):
        now = datetime.utcnow()

        if self.is_blocked(user_id):
            return False, "User is temporarily blocked"

        q = self.requests[user_id]

        # remove old requests outside window
        while q and now - q[0] > self.window:
            q.popleft()

        q.append(now)

        # check limit
        if len(q) > self.max_requests:
            self.blocked_until[user_id] = now + self.block_duration
            return False, "Rate limit exceeded. User blocked temporarily."

        return True, "Request allowed"

    def get_status(self, user_id):
        now = datetime.utcnow()

        q = self.requests[user_id]

        while q and now - q[0] > self.window:
            q.popleft()

        remaining = max(0, self.max_requests - len(q))

        return {
            "user": user_id,
            "requests_in_window": len(q),
            "remaining_requests": remaining,
            "is_blocked": self.is_blocked(user_id),
        }

    def reset_user(self, user_id):
        self.requests[user_id].clear()
        self.blocked_until.pop(user_id, None)


# ---------------- DEMO ----------------
if __name__ == "__main__":
    limiter = RateLimiter(max_requests=3, window_seconds=10, block_seconds=20)

    user = "192.168.1.10"

    for i in range(6):
        allowed, msg = limiter.add_request(user)
        print(i + 1, allowed, msg)

    print("\nStatus:", limiter.get_status(user))
