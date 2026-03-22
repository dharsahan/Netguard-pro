import sqlite3
import datetime
import threading
import subprocess
import os

class AutoResponse:
    def __init__(self, mode="monitor", threshold=80):
        self.mode = mode
        self.threshold = threshold
        self.whitelist = {"127.0.0.1", "::1", "0.0.0.0"}
        self.temp_blocked = {}
        self.db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'netguard.db')
        self._init_db()

        # Start cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT,
                    threat TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT,
                    blocked INTEGER DEFAULT 0
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    blocked_at TEXT,
                    unblock_at TEXT,
                    permanent INTEGER DEFAULT 0,
                    reason TEXT
                )
            ''')
            conn.commit()

    def respond(self, src_ip, dst_ip, threat, score_float, details=""):
        if src_ip in self.whitelist:
            return "WHITELISTED"

        score = int(score_float * 100)
        action = "LOG_ONLY"

        if score >= 90 or threat == "DDOS_ATTEMPT":
            action = "BLOCK_PERM"
            self._block_ip(src_ip, permanent=True, reason=threat)
        elif score >= 70 or threat in {"PORT_SCAN", "BACKDOOR_PORT", "TOR_EXIT", "VPN_PROXY"}:
            action = "BLOCK_TEMP"
            self._block_ip(src_ip, permanent=False, reason=threat)
        elif score >= 50 or threat == "PHISHING":
            action = "ALERT"
        elif score >= 30:
            action = "RATE_LIMIT"

        timestamp = datetime.datetime.now().isoformat()
        
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO incidents (timestamp, src_ip, dst_ip, threat, score, action, details, blocked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, src_ip, dst_ip, threat, score, action, details, 1 if "BLOCK" in action else 0))
            conn.commit()

        return action

    def _block_ip(self, ip, permanent=False, reason=""):
        if self.mode == "active":
            try:
                subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            except subprocess.CalledProcessError as e:
                print(f"Failed to block IP {ip}: {e}")

        now = datetime.datetime.now()
        blocked_at = now.isoformat()
        unblock_at = None

        if not permanent:
            temp_block_mins = int(os.environ.get("TEMP_BLOCK_MINUTES", "30"))
            unblock_time = now + datetime.timedelta(minutes=temp_block_mins)
            unblock_at = unblock_time.isoformat()
            self.temp_blocked[ip] = unblock_time

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (ip, blocked_at, unblock_at, permanent, reason)
                VALUES (?, ?, ?, ?, ?)
            ''', (ip, blocked_at, unblock_at, 1 if permanent else 0, reason))
            conn.commit()

    def _unblock_ip(self, ip):
        if self.mode == "active":
            try:
                subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            except subprocess.CalledProcessError as e:
                print(f"Failed to unblock IP {ip}: {e}")

        if ip in self.temp_blocked:
            del self.temp_blocked[ip]

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('DELETE FROM blocked_ips WHERE ip = ?', (ip,))
            conn.commit()

    def _cleanup_loop(self):
        import time
        while True:
            now = datetime.datetime.now()
            expired_ips = [ip for ip, unblock_time in list(self.temp_blocked.items()) if now >= unblock_time]
            for ip in expired_ips:
                self._unblock_ip(ip)
            time.sleep(60)

    def get_recent_incidents(self, limit=100):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM incidents ORDER BY id DESC LIMIT ?', (limit,))
            return [dict(row) for row in cursor.fetchall()]

    def get_blocked_ips(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM blocked_ips')
            return [dict(row) for row in cursor.fetchall()]

    def get_stats(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM incidents')
            total = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM blocked_ips')
            blocked = cursor.fetchone()[0]
            
            cursor.execute('SELECT threat, COUNT(*) FROM incidents GROUP BY threat')
            by_threat = {row[0]: row[1] for row in cursor.fetchall()}
            
            return {
                "total": total,
                "blocked": blocked,
                "by_threat": by_threat
            }
