"""Phishing URL detector: allowlist -> XGBoost model -> security rules.
Analyses the URL text only; it never visits the link."""
import json, math, re
from collections import Counter
from pathlib import Path

import pandas as pd
import tldextract
from xgboost import XGBClassifier

MODEL_DIR = Path(__file__).parent / "models"
if not MODEL_DIR.exists():                 # files uploaded at repo root
    MODEL_DIR = Path(__file__).parent
_extract = tldextract.TLDExtract(suffix_list_urls=())   # bundled suffix list, no network needed

FREE_HOSTS = {"firebaseapp.com", "web.app", "weebly.com", "weeblysite.com", "workers.dev",
              "pages.dev", "repl.co", "github.io", "netlify.app", "vercel.app",
              "herokuapp.com", "000webhostapp.com", "blogspot.com", "wixsite.com", "glitch.me"}
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "buzz", "cyou", "click", "work"}
BRANDS = ["paypal", "apple", "microsoft", "outlook", "office365", "yahoo", "google", "amazon",
          "netflix", "facebook", "instagram", "whatsapp", "dhl", "fedex", "chase", "wellsfargo",
          "adobe", "dropbox", "docusign", "linkedin", "coinbase", "binance", "metamask"]
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm",
            "support", "webscr", "banking", "wallet", "auth"]

# ---------- load model + lists once ----------
_model = XGBClassifier()
_model.load_model(MODEL_DIR / "url_model.json")
FEATURES = json.loads((MODEL_DIR / "features.json").read_text())
ALLOWLIST = set((MODEL_DIR / "allowlist.txt").read_text().split())
THRESHOLD = 0.5


# ---------- feature extraction (same as Week 5) ----------
def get_host(url):
    url = url.strip().lower()
    url = re.sub(r'^[a-z]+://', '', url)
    host = re.split(r'[/?#]', url)[0]
    host = host.split('@')[-1].split(':')[0]
    return host[4:] if host.startswith('www.') else host


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def extract_features(url):
    host = get_host(url)
    ext = _extract(host)
    sub, dom, tld = ext.subdomain, ext.domain, ext.suffix
    registered = f"{dom}.{tld}" if tld else dom
    digits = sum(ch.isdigit() for ch in host)
    return {
        "host_length":      len(host),
        "domain_length":    len(dom),
        "num_subdomains":   len(sub.split('.')) if sub else 0,
        "num_dots":         host.count('.'),
        "num_hyphens":      host.count('-'),
        "num_digits":       digits,
        "digit_ratio":      digits / max(len(host), 1),
        "is_ip":            int(bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host))),
        "suspicious_tld":   int(tld.split('.')[-1] in SUSPICIOUS_TLDS),
        "free_hosting":     int(registered in FREE_HOSTS),
        "brand_misplaced":  int(any(b in host for b in BRANDS) and dom not in BRANDS),
        "keyword_in_host":  int(any(k in host for k in KEYWORDS)),
        "has_punycode":     int('xn--' in host),
        "domain_entropy":   entropy(dom),
        "subdomain_length": len(sub),
        "host_entropy":     entropy(host.replace('.', '')),
    }


def registered_domain(url):
    ext = _extract(get_host(url))
    return f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain


# ---------- human-readable red flags (display rules, not the model's internals) ----------
def red_flags(f):
    flags = []
    if f["is_ip"]:               flags.append("Uses a raw IP address instead of a domain name")
    if f["free_hosting"]:        flags.append("Hosted on a free platform that anyone can use")
    if f["brand_misplaced"]:     flags.append("Contains a well-known brand name, but isn't that brand's real domain")
    if f["keyword_in_host"]:     flags.append("Contains phishing-style words (login, verify, secure, account...)")
    if f["suspicious_tld"]:      flags.append("Uses a domain ending often abused by attackers")
    if f["has_punycode"]:        flags.append("Uses look-alike (punycode) characters")
    if f["num_digits"] >= 3:     flags.append("Contains many digits")
    if f["num_hyphens"] >= 2:    flags.append("Contains several hyphens")
    if f["num_subdomains"] >= 2: flags.append("Has several subdomain levels")
    if f["host_entropy"] >= 4.0: flags.append("Name looks randomly generated")
    return flags


# ---------- main entry point ----------
def check_url(url):
    host = get_host(url)
    reg = registered_domain(url)
    if reg in ALLOWLIST:
        return {"host": host, "verdict": "SAFE", "source": "allowlist",
                "probability": 0.0, "flags": []}

    f = extract_features(url)
    p = float(_model.predict_proba(pd.DataFrame([f])[FEATURES])[0, 1])
    flags = red_flags(f)

    if p < THRESHOLD:
        verdict = "SAFE"
    elif f["free_hosting"] and not (f["brand_misplaced"] or f["keyword_in_host"]):
        verdict = "CAUTION"
    else:
        verdict = "PHISHING"
    return {"host": host, "verdict": verdict, "source": "model",
            "probability": p, "flags": flags}
