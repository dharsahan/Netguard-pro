import threading
import time
import math
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP, Raw, conf

class PacketSniffer:
    def __init__(self, on_packet: callable, iface: str = None):
        self.on_packet = on_packet
        self.iface = iface if iface else conf.iface
        self.stop_flag = False
        self.thread = None
        self.ip_history = defaultdict(list)
        self.history_lock = threading.Lock()

    def start(self):
        self.stop_flag = False
        self.thread = threading.Thread(target=self._run_sniff, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_flag = True
        if self.thread:
            self.thread.join(timeout=2.0)

    def _run_sniff(self):
        # prn is called for every packet. stop_filter stops when True.
        sniff(iface=self.iface, prn=self._process, stop_filter=lambda p: self.stop_flag, store=0)

    def _entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy

    def _process(self, pkt):
        feat = self._extract(pkt)
        if feat:
            self.on_packet(feat)

    def _extract(self, pkt) -> dict:
        if not pkt.haslayer(IP):
            return None

        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ttl = ip_layer.ttl
        protocol = ip_layer.proto
        pkt_len = len(pkt)

        payload_len = 0
        entropy = 0.0
        if pkt.haslayer(Raw):
            raw_data = bytes(pkt[Raw])
            payload_len = len(raw_data)
            entropy = self._entropy(raw_data)

        sport = 0
        dport = 0
        tcp_flags = 0
        window_size = 0
        if pkt.haslayer(TCP):
            tcp_layer = pkt[TCP]
            sport = tcp_layer.sport
            dport = tcp_layer.dport
            tcp_flags = int(tcp_layer.flags)
            window_size = tcp_layer.window
        elif pkt.haslayer(UDP):
            udp_layer = pkt[UDP]
            sport = udp_layer.sport
            dport = udp_layer.dport

        # Calculate packet rate for src_ip (last 60 seconds)
        now = time.time()
        with self.history_lock:
            history = self.ip_history[src_ip]
            # Remove entries older than 60s
            while history and history[0] < now - 60:
                history.pop(0)
            history.append(now)
            pkt_rate = len(history)

        url = ""
        if pkt.haslayer('DNSQR'):
            try:
                # DNS query name
                url = pkt['DNSQR'].qname.decode('utf-8', errors='ignore').rstrip('.')
            except Exception:
                pass

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ttl": ttl,
            "protocol": protocol,
            "pkt_len": pkt_len,
            "payload_len": payload_len,
            "entropy": entropy,
            "sport": sport,
            "dport": dport,
            "tcp_flags": tcp_flags,
            "window_size": window_size,
            "pkt_rate": pkt_rate,
            "url": url,
            "timestamp": now
        }
