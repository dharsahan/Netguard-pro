import pytest
from detection.ml_engine import MLEngine

def test_malware_ports():
    engine = MLEngine()
    res = engine.ingest({"sport": 4444})
    assert res["threat_type"] == "BACKDOOR_PORT"
    assert res["anomaly_score"] == 0.95

def test_ddos_detection():
    engine = MLEngine()
    res = engine.ingest({"pkt_rate": 101})
    assert res["threat_type"] == "DDOS_ATTEMPT"
    assert res["anomaly_score"] == 0.90

def test_port_scan():
    engine = MLEngine()
    res = engine.ingest({"tcp_flags": 2, "payload_len": 0, "pkt_rate": 60})
    assert res["threat_type"] == "PORT_SCAN"
    assert res["anomaly_score"] == 0.75

def test_encrypted_tunnel():
    engine = MLEngine()
    res = engine.ingest({"entropy": 8.0})
    assert res["threat_type"] == "ENCRYPTED_TUNNEL"
    assert res["anomaly_score"] == 0.65

def test_baseline_training():
    engine = MLEngine(baseline_size=5)
    for _ in range(4):
        res = engine.ingest({"pkt_len": 100})
        assert res["threat_type"] == "NORMAL"
        assert not engine.trained
    
    # 5th packet should trigger training
    res = engine.ingest({"pkt_len": 100})
    assert engine.trained
