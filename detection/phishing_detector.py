import requests
import tldextract
import re

class PhishingDetector:
    def __init__(self):
        self.threat_domains = set()
        self._load_feeds()

    def _load_feeds(self):
        try:
            r = requests.get("https://urlhaus.abuse.ch/downloads/text/")
            r.raise_for_status()
            lines = r.text.splitlines()
            for line in lines:
                if line.strip() and not line.startswith('#'):
                    # To prevent blocking major legitimate domains that host user content,
                    # we do not add domain-only blocks for them if they appear in URLhaus
                    # (since URLhaus usually lists specific malicious URLs on those services).
                    ext = tldextract.extract(line)
                    if ext.domain and ext.suffix:
                        domain = f"{ext.domain}.{ext.suffix}"
                        whitelist = {"google.com", "github.com", "dropbox.com", "onedrive.com", "aws.dev", "amazonaws.com"}
                        if domain not in whitelist:
                            self.threat_domains.add(domain)
        except Exception as e:
            print(f"Error loading feeds: {e}")

    def score(self, url: str) -> dict:
        score = 0
        reasons = []
        domain = ""

        if not url:
            return {"score": 0, "level": "SAFE", "reasons": reasons, "domain": domain}

        ext = tldextract.extract(url)
        domain = f"{ext.domain}.{ext.suffix}"

        # IP as hostname
        if re.match(r"^([0-9]{1,3}\.){3}[0-9]{1,3}$", ext.domain):
            score += 40
            reasons.append("IP address as hostname")

        if domain and domain in self.threat_domains:
            score += 60
            reasons.append("Domain in threat feeds")

        suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".pw"}
        if f".{ext.suffix}" in suspicious_tlds:
            score += 25
            reasons.append("Suspicious TLD")

        phishing_keywords = {
            "login", "verify", "update", "secure", "account", "banking",
            "paypal", "confirm", "password", "signin", "wallet", "suspended",
            "urgent", "alert"
        }
        for kw in phishing_keywords:
            if kw in url.lower():
                score += 10
                reasons.append(f"Phishing keyword found: {kw}")

        subdomains = ext.subdomain.split('.')
        if len(subdomains) > 3:
            score += 20
            reasons.append("More than 3 subdomains")

        if len(url) > 100:
            score += 15
            reasons.append("URL length > 100 characters")

        if '@' in url or url.count('-') > 4:
            score += 30
            reasons.append("Contains @ or more than 4 hyphens")

        if any(ord(c) > 127 for c in domain):
            score += 15
            reasons.append("Homograph attack detected")

        score = min(score, 100)

        if score >= 60:
            level = "HIGH RISK"
        elif score >= 30:
            level = "MEDIUM RISK"
        elif score >= 10:
            level = "LOW RISK"
        else:
            level = "SAFE"

        return {"score": score, "level": level, "reasons": reasons, "domain": domain}
