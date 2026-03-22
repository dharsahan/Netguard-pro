import numpy as np
from collections import deque
from sklearn.ensemble import IsolationForest
import logging

class MLEngine:
    def __init__(self, baseline_size=500):
        self.baseline_size = baseline_size
        self.buffer = deque(maxlen=baseline_size)
        self.model = None
        self.trained = False

    FEATURE_KEYS = [
        "ttl", "protocol", "pkt_len", "payload_len", "entropy",
        "sport", "dport", "tcp_flags", "window_size", "pkt_rate"
    ]

    MALWARE_PORTS = {4444, 1337, 31337, 9999, 6666, 8080, 1234, 12345}

    def ingest(self, features: dict) -> dict:
        sport = features.get("sport", 0)
        dport = features.get("dport", 0)
        if sport in self.MALWARE_PORTS or dport in self.MALWARE_PORTS:
            return {"threat_type": "BACKDOOR_PORT", "anomaly_score": 0.95, "trained": self.trained}
        
        pkt_rate = features.get("pkt_rate", 0)
        if pkt_rate > 100:
            return {"threat_type": "DDOS_ATTEMPT", "anomaly_score": 0.90, "trained": self.trained}

        tcp_flags = features.get("tcp_flags", 0)
        payload_len = features.get("payload_len", 0)
        # Port scan requires many packets (handled by pkt_rate or anomaly detection)
        # Just checking SYN flag is too noisy, but we can flag it slightly if rate is also somewhat high
        if tcp_flags == 2 and payload_len == 0 and pkt_rate > 50:
            return {"threat_type": "PORT_SCAN", "anomaly_score": 0.75, "trained": self.trained}

        entropy = features.get("entropy", 0.0)
        # Entropy of 7.2 is common for normal HTTPS. Let's raise the threshold to 7.9 or rely on the ML model
        if entropy > 7.9:
            return {"threat_type": "ENCRYPTED_TUNNEL", "anomaly_score": 0.65, "trained": self.trained}

        if not self.trained:
            # Buffer packet for training
            vec = [features.get(k, 0) for k in self.FEATURE_KEYS]
            self.buffer.append(vec)
            if len(self.buffer) >= self.baseline_size:
                self._train()
            return {"threat_type": "NORMAL", "anomaly_score": 0.0, "trained": self.trained}
        
        # Trained
        vec = [features.get(k, 0) for k in self.FEATURE_KEYS]
        score = self._predict(vec)
        if score > 0.7:
            return {"threat_type": "ANOMALY", "anomaly_score": score, "trained": self.trained}
        
        return {"threat_type": "NORMAL", "anomaly_score": score, "trained": self.trained}

    def _train(self):
        logging.info("Training IsolationForest model...")
        X = np.array(self.buffer)
        self.model = IsolationForest(contamination=0.05, n_estimators=100, random_state=42)
        self.model.fit(X)
        self.trained = True
        logging.info("Model trained successfully.")

    def _predict(self, vec):
        if not self.model:
            return 0.0
        X = np.array([vec])
        # IF returns -1 for anomaly, 1 for normal
        pred = self.model.predict(X)[0]
        # score_samples returns anomaly score (smaller is more anomalous)
        score = self.model.score_samples(X)[0]
        # Normalize to 0-1
        norm_score = 1.0 - (1.0 / (1.0 + np.exp(-score)))
        return float(norm_score)
