import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update",
                    "bank", "confirm", "signin", "password", "paypal"]

def extract_features(url):
    url = str(url).strip()
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = parsed.hostname or ""
    except ValueError:
        parsed = urlparse("http://invalid")
        host = ""
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    n = max(len(url), 1)
    letters = sum(c.isalpha() for c in url)
    digits = sum(c.isdigit() for c in url)
    specials = len(url) - letters - digits
    return {
        "url_length": len(url),
        "domain_length": len(host),
        "num_subdomains": max(len(parts) - 2, 0),
        "tld_length": len(parts[-1]) if host else 0,
        "is_ip": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "is_https": int(parsed.scheme == "https"),
        "num_letters": letters,
        "num_digits": digits,
        "digit_ratio": digits / n,
        "num_special": specials,
        "special_ratio": specials / n,
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_equals": url.count("="),
        "num_qmark": url.count("?"),
        "num_ampersand": url.count("&"),
        "num_slashes": url.count("/"),
        "path_length": len(parsed.path),
        "has_at": int("@" in url),
        "has_percent": int("%" in url),
        "has_suspicious_word": int(any(w in url.lower() for w in SUSPICIOUS_WORDS)),
    }


import math
from collections import Counter

RISKY_TLDS = {"xyz", "top", "gq", "tk", "ml", "ga", "cf", "click", "work",
              "support", "live", "icu", "buzz", "site", "online", "ru", "cn"}

def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())

def extract_domain_features(url):
    url = str(url).strip()
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        host = ""
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    tld = parts[-1] if host else ""
    name = parts[-2] if len(parts) >= 2 else host
    n = max(len(host), 1)
    digits = sum(c.isdigit() for c in host)
    vowels = sum(c in "aeiou" for c in name)
    return {
        "domain_length": len(host),
        "name_length": len(name),
        "num_subdomains": max(len(parts) - 2, 0),
        "tld_length": len(tld),
        "risky_tld": int(tld in RISKY_TLDS),
        "is_ip": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "num_digits_host": digits,
        "digit_ratio_host": digits / n,
        "num_hyphens_host": host.count("-"),
        "num_dots_host": host.count("."),
        "host_entropy": _entropy(host),
        "name_entropy": _entropy(name),
        "vowel_ratio_name": vowels / max(len(name), 1),
        "suspicious_word_host": int(any(w in host for w in SUSPICIOUS_WORDS)),
    }
