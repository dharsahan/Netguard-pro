import hashlib
from collections import defaultdict

class DeviceFingerprinter:
    def __init__(self):
        # fingerprint hash -> set of IPs seen
        self.fp_to_ips = defaultdict(set)

    def fingerprint(self, features: dict) -> dict:
        ttl = features.get("ttl", 0)
        window_size = features.get("window_size", 0)
        user_agent = features.get("user_agent", "")
        src_ip = features.get("src_ip", "")

        # OS detection from TTL
        if ttl <= 64:
            os_guess = "Linux/Android"
        elif ttl <= 128:
            os_guess = "Windows"
        else:
            os_guess = "macOS/iOS/Network Device"

        # Headless browser detection
        ua_lower = user_agent.lower()
        headless_keywords = ["phantomjs", "selenium", "headlesschrome", "puppeteer", "playwright", "webdriver"]
        is_headless = any(kw in ua_lower for kw in headless_keywords)

        # Fingerprint hash
        fp_input = f"{ttl}:{window_size}:{user_agent}"
        fp_hash = hashlib.sha256(fp_input.encode('utf-8')).hexdigest()[:16]

        self.fp_to_ips[fp_hash].add(src_ip)
        seen_ips = len(self.fp_to_ips[fp_hash])
        multi_ip_flag = seen_ips > 5

        # Risk scoring
        risk_score = 0
        if is_headless:
            risk_score += 30
        if seen_ips > 10:
            risk_score += 20
        elif multi_ip_flag:
            risk_score += 25

        return {
            "fingerprint": fp_hash,
            "os_guess": os_guess,
            "is_headless": is_headless,
            "risk_score": min(risk_score, 100),
            "seen_ips": seen_ips,
            "multi_ip_flag": multi_ip_flag
        }
