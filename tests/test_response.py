import pytest
import os
from response.auto_response import AutoResponse

def test_whitelist():
    resp = AutoResponse(mode="monitor")
    assert resp.respond("127.0.0.1", "1.1.1.1", "NORMAL", 0.0) == "WHITELISTED"

def test_block_perm():
    resp = AutoResponse(mode="monitor")
    assert resp.respond("192.168.1.2", "1.1.1.1", "DDOS_ATTEMPT", 0.95) == "BLOCK_PERM"

def test_block_temp():
    resp = AutoResponse(mode="monitor")
    assert resp.respond("192.168.1.3", "1.1.1.1", "PORT_SCAN", 0.75) == "BLOCK_TEMP"

def test_alert():
    resp = AutoResponse(mode="monitor")
    assert resp.respond("192.168.1.4", "1.1.1.1", "PHISHING", 0.55) == "ALERT"

def test_stats():
    resp = AutoResponse(mode="monitor")
    # clear db for test if needed, or just add and check increments
    initial = resp.get_stats()["total"]
    resp.respond("192.168.1.5", "1.1.1.1", "NORMAL", 0.1)
    new_stats = resp.get_stats()
    assert new_stats["total"] == initial + 1
