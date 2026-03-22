import os
import asyncio
import threading
from dotenv import load_dotenv
from scapy.all import conf
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from capture.sniffer import PacketSniffer
from detection.ml_engine import MLEngine
from detection.phishing_detector import PhishingDetector
from detection.darkweb_detector import DarkWebDetector
from detection.fingerprinter import DeviceFingerprinter
from detection.threat_feeds import ThreatFeedAggregator
from response.auto_response import AutoResponse
import api.server as server

load_dotenv()

console = Console()

def main():
    if os.geteuid() != 0:
        console.print("[bold red]Warning: NetGuard Pro requires root privileges for Scapy and iptables.[/bold red]")
        console.print("[yellow]Continuing, but some features may not work correctly.[/yellow]")

    console.print(Panel.fit(
        Text("NetGuard Pro", justify="center", style="bold cyan"),
        title="[bold green]Network Security System[/bold green]",
        subtitle="[cyan]Initializing...[/cyan]"
    ))

    # Initialize Modules
    feeds = ThreatFeedAggregator()
    phishing = PhishingDetector()
    darkweb = DarkWebDetector()
    fingerprinter = DeviceFingerprinter()
    ml_engine = MLEngine(baseline_size=int(os.environ.get("BASELINE_SIZE", 500)))
    auto_response = AutoResponse(mode=os.environ.get("MODE", "monitor"), threshold=int(os.environ.get("BLOCK_THRESHOLD", 80)))

    server.auto_response = auto_response
    server.ml_engine = ml_engine
    server.threat_feeds = feeds
    server.darkweb = darkweb

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def handle_packet(features: dict):
        if not features:
            return

        ml_result = ml_engine.ingest(features)
        url = features.get("url", "")
        phish_result = phishing.score(url) if url else {"score": 0, "level": "SAFE", "reasons": []}
        dw_result = darkweb.check_ip(features["src_ip"])
        fp_result = fingerprinter.fingerprint(features)
        feed_hit = feeds.is_malicious_ip(features["src_ip"])

        scores = [ml_result.get("anomaly_score", 0), phish_result.get("score", 0) / 100.0]
        max_score = max(scores) if scores else 0.0

        if feed_hit:
            threat_type = "KNOWN_MALICIOUS"
            max_score = 1.0
        elif dw_result.get("risk") == "TOR_EXIT":
            threat_type = "TOR_EXIT"
            max_score = max(0.8, max_score)
        elif phish_result.get("score", 0) >= 60:
            threat_type = "PHISHING"
            max_score = max(0.6, max_score)
        elif ml_result.get("threat_type") != "NORMAL":
            threat_type = ml_result["threat_type"]
        else:
            threat_type = "NORMAL"

        action = auto_response.respond(features["src_ip"], features["dst_ip"], threat_type, max_score, details=str(features))

        if max_score > 0.3:
            log_msg = f"[{features['timestamp']}] {features['src_ip']} -> {features['dst_ip']} | {threat_type} ({int(max_score*100)}) | {action}"
            color = "red" if max_score >= 0.8 else "yellow" if max_score >= 0.5 else "cyan"
            console.print(f"[{color}]{log_msg}[/{color}]")

        event = {
            "type": "ALERT" if max_score > 0.5 else ("BLOCK" if "BLOCK" in action else "NORMAL"),
            "timestamp": features["timestamp"],
            "src_ip": features["src_ip"],
            "dst_ip": features["dst_ip"],
            "threat": threat_type,
            "score": int(max_score * 100),
            "action": action,
            "phishing": phish_result,
            "dark_web": dw_result,
            "fingerprint": fp_result.get("fingerprint", ""),
            "os_guess": fp_result.get("os_guess", ""),
            "ml_trained": ml_engine.trained
        }

        asyncio.run_coroutine_threadsafe(server.broadcast(event), loop)

    iface = os.environ.get("INTERFACE", "")
    sniffer = PacketSniffer(on_packet=handle_packet, iface=iface if iface else None)
    sniffer.start()

    console.print(f"[bold green]Starting dashboard server on port {os.environ.get('DASHBOARD_PORT', 8000)}...[/bold green]")
    import uvicorn
    uvicorn.run(server.app, host="0.0.0.0", port=int(os.environ.get("DASHBOARD_PORT", 8000)))

if __name__ == "__main__":
    main()
