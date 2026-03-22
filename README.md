# NetGuard Pro

A complete, production-ready, AI-powered network security and threat detection system for Arch Linux.

## Features

- **Live Packet Capture**: Scapy-based network sniffing in a non-blocking daemon thread.
- **Multiple Detection Engines**:
  - **ML Engine**: Unsupervised learning (Isolation Forest) for anomaly detection.
  - **Phishing Detector**: URL analysis with domain feeds and heuristic scoring.
  - **Dark Web Detector**: Tor exit node and VPN/Datacenter tracking.
  - **Device Fingerprinter**: Traffic-based OS guessing and headless browser detection.
  - **Threat Feeds**: Aggregates from Feodo Tracker, OpenPhish, and URLhaus.
- **Auto-Response**: Temporary and permanent iptables blocking (in active mode).
- **Dashboard**: Real-time React dashboard via WebSockets.

## Architecture

```
Scapy Capture -> Feature Extraction -> Detection Engines -> Auto-Response -> SQLite -> WebSockets -> Dashboard
                                      ├── ML Engine
                                      ├── Phishing
                                      ├── Dark Web
                                      ├── Fingerprinter
                                      └── Threat Feeds
```

## Quick Start

1. Clone the repository
2. Run setup script: `./setup.sh`
3. Start the application: `sudo ./venv/bin/python main.py`

## Setup (Arch Linux)

The `setup.sh` script automates dependency installation using `pacman` and `pip`:
- Installs Python, pip, libpcap, iptables, and wireshark-cli.
- Creates a `venv` and installs required packages (Scapy, FastAPI, scikit-learn, etc.).

## Environment Variables (.env)

| Variable | Description | Default |
|----------|-------------|---------|
| `MODE` | `monitor` (log only) or `active` (real iptables blocks) | `monitor` |
| `INTERFACE` | Network interface to sniff (blank for auto-detect) | `` |
| `BASELINE_SIZE` | Packets needed before ML trains | `500` |
| `BLOCK_THRESHOLD` | Threat score (0-100) to trigger block | `80` |
| `TEMP_BLOCK_MINUTES` | Duration for temporary blocks | `30` |
| `DASHBOARD_PORT` | Port for the web dashboard | `8000` |

## API Endpoints

- `GET /` : React dashboard
- `GET /api/incidents` : Recent threat incidents
- `GET /api/blocked` : Currently blocked IPs
- `GET /api/stats` : Global statistics
- `GET /api/status` : System health and ML status
- `POST /api/unblock/{ip}` : Manually remove block
- `WS /ws` : Real-time event stream

## ML Training

The ML engine starts in a buffering state. Once it sees `BASELINE_SIZE` packets, it trains an `IsolationForest` model on the baseline traffic to detect future anomalies.

## Modes

- **Monitor**: Logs incidents and simulates actions without applying real iptables rules.
- **Active**: Actively applies `iptables -A INPUT -s {ip} -j DROP` to block threats.

## Troubleshooting

- **Permissions**: Scapy requires root privileges (`sudo`). If not root, packet capture will fail.
- **iptables**: In active mode, ensure `iptables` is available on the system path.
