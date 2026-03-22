from detection.phishing_detector import PhishingDetector

def test_ip_hostname():
    detector = PhishingDetector()
    res = detector.score("http://192.168.1.1/login")
    assert res["score"] >= 40
    assert "IP address as hostname" in res["reasons"]

def test_suspicious_tld():
    detector = PhishingDetector()
    res = detector.score("http://example.tk/test")
    assert res["score"] >= 25

def test_keywords():
    detector = PhishingDetector()
    res = detector.score("http://example.com/login-verify-paypal")
    assert res["score"] >= 30 # 10 for each keyword
    assert res["level"] in ["MEDIUM RISK", "HIGH RISK"]

def test_safe_url():
    detector = PhishingDetector()
    res = detector.score("https://google.com")
    assert res["level"] == "SAFE"
    assert res["score"] == 0

def test_long_url():
    detector = PhishingDetector()
    res = detector.score("http://example.com/" + "a"*100)
    assert res["score"] >= 15
