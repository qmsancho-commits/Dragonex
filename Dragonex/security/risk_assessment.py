from urllib.parse import urlparse
import ipaddress, re

SUSPICIOUS_WORDS = ("login", "verify", "wallet", "account", "secure", "password", "update", "invoice")

def assess_url(url):
    p = urlparse(url if "://" in url else "https://" + url)
    host = (p.hostname or "").lower().rstrip(".")
    reasons, score = [], 0
    if p.scheme != "https":
        score += 15; reasons.append("Connection does not use HTTPS")
    if not host:
        score += 50; reasons.append("Missing or invalid hostname")
    try:
        ipaddress.ip_address(host)
        score += 25; reasons.append("Website uses a raw IP address")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        score += 30; reasons.append("Internationalized/punycode domain")
    if len(host) > 45:
        score += 10; reasons.append("Unusually long hostname")
    if host.count("-") >= 3:
        score += 10; reasons.append("Hostname contains many hyphens")
    if host.count(".") >= 4:
        score += 10; reasons.append("Unusually deep subdomain structure")
    if re.search(r"@|%40", url):
        score += 25; reasons.append("URL contains an @ sign that may disguise its destination")
    matches = [w for w in SUSPICIOUS_WORDS if w in (host + p.path).lower()]
    if matches:
        score += min(20, len(matches) * 5)
        reasons.append("Sensitive-account wording in URL: " + ", ".join(matches))
    score = min(score, 100)
    category = "LOW RISK" if score < 20 else "MEDIUM RISK" if score < 45 else "HIGH RISK" if score < 75 else "CRITICAL RISK"
    return {"score": score, "category": category, "reasons": reasons,
            "note": "Heuristic assessment only; not verified threat intelligence."}
