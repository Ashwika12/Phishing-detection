import os
import joblib
import pandas as pd

try:
    from features import extract_features, extract_domain_features
except ImportError:
    from src.features import extract_features, extract_domain_features

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "models", "model.pkl")
_bundle = joblib.load(_PATH)
_model, _cols = _bundle["model"], _bundle["columns"]


def _rule_signals(url):
    f = extract_features(url)
    d = extract_domain_features(url)
    s = []
    if d["is_ip"]:
        s.append(("Uses an IP address instead of a domain name", 35))
    if f["has_at"]:
        s.append(("Contains an '@' symbol", 25))
    if d["risky_tld"]:
        s.append(("Uses a domain ending common in phishing sites", 20))
    if d["num_subdomains"] >= 3:
        s.append(("Has many subdomains", 15))
    if not f["is_https"]:
        s.append(("Does not use HTTPS", 10))
    if f["has_suspicious_word"]:
        s.append(("Contains words like login, verify or secure", 10))
    if d["num_hyphens_host"] >= 2:
        s.append(("Has many hyphens in the domain", 10))
    if f["url_length"] > 75:
        s.append(("Very long URL", 10))
    return s


def score_url(url):
    row = pd.DataFrame([extract_domain_features(url)])[_cols]
    ml = float(_model.predict_proba(row)[0][1]) * 100
    signals = _rule_signals(url)
    rule = min(100, sum(w for _, w in signals))
    risk = round(0.7 * ml + 0.3 * rule)
    level = "Low" if risk < 30 else "Medium" if risk < 60 else "High"
    return {
        "url": url,
        "risk_score": risk,
        "level": level,
        "model_probability": round(ml, 1),
        "rule_score": rule,
        "reasons": [r for r, _ in signals],
    }
