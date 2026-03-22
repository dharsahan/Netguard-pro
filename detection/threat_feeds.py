import requests
import threading
import datetime
import os

class ThreatFeedAggregator:
    def __init__(self):
        self.malicious_ips = set()
        self.malicious_domains = set()
        self.malicious_urls = set()
        self.last_refresh = None
        self.refresh()
        
        refresh_minutes = int(os.environ.get("FEED_REFRESH_MINUTES", "30"))
        self._schedule_refresh(refresh_minutes)

    def _schedule_refresh(self, minutes):
        self.timer = threading.Timer(minutes * 60, self._timer_callback, args=[minutes])
        self.timer.daemon = True
        self.timer.start()

    def _timer_callback(self, minutes):
        self.refresh()
        self._schedule_refresh(minutes)

    def refresh(self):
        try:
            # Feodo Tracker IPs
            r = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", timeout=10)
            if r.status_code == 200:
                self.malicious_ips = {line for line in r.text.splitlines() if line and not line.startswith('#')}
        except Exception as e:
            print(f"Failed to fetch Feodo IPs: {e}")

        try:
            # OpenPhish URLs
            r = requests.get("https://openphish.com/feed.txt", timeout=10)
            if r.status_code == 200:
                self.malicious_urls = {line.strip() for line in r.text.splitlines() if line.strip()}
        except Exception as e:
            print(f"Failed to fetch OpenPhish URLs: {e}")

        try:
            # URLhaus domains
            r = requests.get("https://urlhaus.abuse.ch/downloads/text/", timeout=10)
            if r.status_code == 200:
                import tldextract
                domains = set()
                for line in r.text.splitlines():
                    if line and not line.startswith('#'):
                        ext = tldextract.extract(line)
                        domains.add(f"{ext.domain}.{ext.suffix}")
                self.malicious_domains = domains
        except Exception as e:
            print(f"Failed to fetch URLhaus domains: {e}")

        self.last_refresh = datetime.datetime.now()

    def is_malicious_ip(self, ip: str) -> bool:
        return ip in self.malicious_ips

    def is_malicious_domain(self, domain: str) -> bool:
        return domain in self.malicious_domains
