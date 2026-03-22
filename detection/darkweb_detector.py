import requests
import functools
import threading

class DarkWebDetector:
    def __init__(self):
        self.tor_exits = set()
        self.refresh_tor_exits()
        self.timer = threading.Timer(30 * 60, self.refresh_tor_exits)
        self.timer.start()

    def refresh_tor_exits(self):
        try:
            r = requests.get("https://check.torproject.org/torbulkexitlist", timeout=8)
            r.raise_for_status()
            self.tor_exits = set(r.text.splitlines())
        except Exception as e:
            print(f"Error fetching Tor exits: {e}")

    @functools.lru_cache(maxsize=2048)
    def check_ip(self, ip: str) -> dict:
        is_tor = ip in self.tor_exits
        is_vpn = False
        is_datacenter = False
        asn = ""
        org = ""
        risk = "CLEAN"

        # Skip local/private IP addresses
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("127.") or ip.startswith("172."):
            return {"ip": ip, "is_tor": False, "is_vpn": False, "is_datacenter": False, "asn": "Local", "org": "Local", "risk": "CLEAN"}

        try:
            url = f"http://ip-api.com/json/{ip}?fields=proxy,hosting,as,org"
            r = requests.get(url, timeout=2)
            # Only process if status is 200 to avoid failing on rate limits (429)
            if r.status_code == 200:
                data = r.json()
                is_vpn = data.get("proxy", False)
                is_datacenter = data.get("hosting", False)
                asn = data.get("as", "")
                org = data.get("org", "")
        except Exception as e:
            # Silently fail on rate limits/timeouts instead of spamming console
            pass

        DATACENTER_ASNS = {"AS14061", "AS16509", "AS15169", "AS8075", "AS20473", "AS63949"}
        if any(dc_asn in asn for dc_asn in DATACENTER_ASNS):
            is_datacenter = True

        if is_tor:
            risk = "TOR_EXIT"
        elif is_vpn:
            risk = "VPN_PROXY"
        elif is_datacenter:
            risk = "DATACENTER"

        return {"ip": ip, "is_tor": is_tor, "is_vpn": is_vpn, "is_datacenter": is_datacenter, "asn": asn, "org": org, "risk": risk}

    def check_domain(self, domain: str) -> dict:
        if domain.endswith(".onion"):
            risk = "TOR_ONION"
        elif domain.endswith(".i2p"):
            risk = "I2P_NETWORK"
        else:
            risk = "CLEAN"
        return {"domain": domain, "risk": risk}
