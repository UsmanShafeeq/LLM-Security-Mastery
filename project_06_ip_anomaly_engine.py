import hashlib
import json
import time
import random
import numpy as np

from datetime import datetime
from collections import deque, defaultdict

from sklearn.ensemble import IsolationForest


class Merkle:

    def __init__(self, items):
        self.root = self._build(items)

    def h(self, x):
        return hashlib.sha256(x.encode()).hexdigest()

    def _build(self, nodes):

        if len(nodes) == 1:
            return self.h(nodes[0])

        nxt = []

        for i in range(0, len(nodes), 2):

            a = nodes[i]
            b = nodes[i + 1] if i + 1 < len(nodes) else a

            nxt.append(self.h(a + b))

        return self._build(nxt)


class Node:

    def __init__(self, nid):
        self.id = nid
        self.q = deque(maxlen=120)
        self.root = None


class SOC:

    def __init__(self):

        self.nodes = {"A": Node("A"), "B": Node("B"), "C": Node("C")}

        self.stream = deque()

        self.model = IsolationForest(contamination=0.08)
        self.ready = False

        self.alerts = []

    # -------------------------
    # hash
    # -------------------------
    def h(self, x):
        return hashlib.sha256(x.encode()).hexdigest()

    # -------------------------
    # ingest stream
    # -------------------------
    def push(self, log):
        self.stream.append(log)

    # -------------------------
    # distribute logs
    # -------------------------
    def dispatch(self):

        while self.stream:

            log = self.stream.popleft()
            random.choice(list(self.nodes.values())).q.append(log)

    # -------------------------
    # merkle per node
    # -------------------------
    def merkle(self):

        for n in self.nodes.values():

            if not n.q:
                continue

            leaves = [self.h(l) for l in n.q]
            n.root = Merkle(leaves).root

    # -------------------------
    # features
    # -------------------------
    def feat(self):

        X = []

        for n in self.nodes.values():

            rate = len(n.q)
            risk = sum(1 for x in n.q if "FAILED" in x or "ROOT" in x)

            X.append([rate, risk])

        return np.array(X)

    # -------------------------
    # ML train
    # -------------------------
    def train(self):

        X = self.feat()

        if len(X) < 2:
            return

        self.model.fit(X)
        self.ready = True

    # -------------------------
    # ML detect
    # -------------------------
    def ml(self):

        if not self.ready:
            return False

        return any(self.model.predict(self.feat()) == -1)

    # -------------------------
    # consensus check
    # -------------------------
    def consensus(self):

        roots = [n.root for n in self.nodes.values() if n.root]

        return len(set(roots)) == 1

    # -------------------------
    # alert
    # -------------------------
    def alert(self, tag):

        out = {
            "ts": datetime.utcnow().isoformat(),
            "tag": tag,
            "nodes": {k: len(v.q) for k, v in self.nodes.items()},
            "ml": self.ml(),
            "consensus": self.consensus(),
        }

        self.alerts.append(out)
        print(json.dumps(out, indent=2))

    # -------------------------
    # detect engine
    # -------------------------
    def detect(self):

        if self.ml():
            self.alert("ML_ANOMALY")

        if not self.consensus():
            self.alert("CHAIN_BREAK")

    # -------------------------
    # simulation
    # -------------------------
    def simulate(self):

        base = ["LOGIN OK", "SSH OPEN", "READ FILE"] * 10
        attack = ["FAILED LOGIN", "ROOT ATTEMPT", "BRUTE FORCE"] * 40

        for l in base + attack:

            self.push(l)
            self.dispatch()
            self.merkle()
            self.train()
            self.detect()

            time.sleep(0.01)

    # -------------------------
    # run
    # -------------------------
    def run(self):

        self.simulate()
        return len(self.alerts)


if __name__ == "__main__":

    s = SOC()
    print("\nALERTS:", s.run())
