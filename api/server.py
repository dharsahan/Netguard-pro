import json
import asyncio
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import os
import datetime

app = FastAPI()

# Placeholder for modules
auto_response = None
ml_engine = None
threat_feeds = None
darkweb = None

connected_clients = set()

class Event(BaseModel):
    type: str
    timestamp: str
    src_ip: str
    dst_ip: str
    threat: str
    score: int
    action: str
    phishing: dict = {}
    dark_web: dict = {}
    fingerprint: str = ""
    os_guess: str = ""
    ml_trained: bool = False

@app.get("/")
async def get_dashboard():
    return FileResponse("dashboard/index.html")

@app.get("/api/incidents")
async def get_incidents(limit: int = 100):
    return auto_response.get_recent_incidents(limit)

@app.get("/api/blocked")
async def get_blocked():
    return auto_response.get_blocked_ips()

@app.get("/api/stats")
async def get_stats():
    stats = auto_response.get_stats()
    stats["uptime"] = "Running"
    return stats

@app.get("/api/status")
async def get_status():
    return {
        "ml_trained": ml_engine.trained if ml_engine else False,
        "feed_counts": {
            "ips": len(threat_feeds.malicious_ips) if threat_feeds else 0,
            "domains": len(threat_feeds.malicious_domains) if threat_feeds else 0
        },
        "tor_exits_count": len(darkweb.tor_exits) if darkweb else 0
    }

@app.post("/api/unblock/{ip}")
async def unblock_ip(ip: str):
    auto_response._unblock_ip(ip)
    return {"status": "success", "ip": ip}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        connected_clients.remove(websocket)

async def broadcast(event: dict):
    if not connected_clients:
        return
    message = json.dumps(event)
    for client in list(connected_clients):
        try:
            await client.send_text(message)
        except Exception:
            connected_clients.remove(client)
