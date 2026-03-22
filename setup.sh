#!/bin/bash
set -e

echo "[+] Installing system dependencies via pacman..."
sudo pacman -S --needed python python-pip libpcap iptables wireshark-cli base-devel

echo "[+] Creating Python virtual environment..."
python -m venv venv

echo "[+] Activating virtual environment and installing packages..."
source venv/bin/activate
pip install -r requirements.txt

echo "[+] Creating data directory..."
mkdir -p data
touch data/.gitkeep

echo "[+] Setup complete."
echo "To run NetGuard Pro:"
echo "  sudo ./venv/bin/python main.py"
