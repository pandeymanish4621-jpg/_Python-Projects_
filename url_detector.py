import re
from urllib.parse import urlparse

# -----------------------------
# Detection Config
# -----------------------------
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "free", "gift", "password", "signin", "confirm"
]

SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz"]

SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]

# -----------------------------
# Detection Functions
# -----------------------------

def is_ip_url(domain):
    return re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain)

def count_subdomains(domain):
    return domain.count(".")

def heuristic_analysis(url):
    score = 0
    reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()

    # IP-based URL
    if is_ip_url(domain):
        score += 3
        reasons.append("IP-based URL")

    # @ symbol trick
    if "@" in url:
        score += 3
        reasons.append("Contains '@' redirection trick")

    # Long URL
    if len(url) > 75:
        score += 2
        reasons.append("Unusually long URL")

    # Multiple subdomains
    if count_subdomains(domain) > 3:
        score += 2
        reasons.append("Too many subdomains")

    # Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            score += 3
            reasons.append(f"Suspicious TLD: {tld}")

    # URL shortener
    for s in SHORTENERS:
        if s in domain:
            score += 2
            reasons.append("URL shortener detected")

    # Hyphen in domain
    if "-" in domain:
        score += 1
        reasons.append("Hyphenated domain")

    # Phishing keywords
    for word in SUSPICIOUS_KEYWORDS:
        if word in url.lower():
            score += 1
            reasons.append(f"Suspicious keyword: {word}")

    # HTTPS spoofing
    if "https" in path:
        score += 1
        reasons.append("HTTPS spoofing in path")

    return score, reasons

# -----------------------------
# Classification
# -----------------------------

def classify(score):
    if score >= 8:
        return "HIGH RISK 🔴 (Likely Malicious/Phishing)"
    elif score >= 5:
        return "MEDIUM RISK 🟠 (Suspicious)"
    elif score >= 3:
        return "LOW RISK 🟡 (Possibly Unsafe)"
    else:
        return "SAFE 🟢 (Likely Legitimate)"

# -----------------------------
# Main Scanner
# -----------------------------

def scan_url(url):
    score, reasons = heuristic_analysis(url)
    risk = classify(score)

    return {
        "url": url,
        "score": score,
        "risk": risk,
        "reasons": reasons
    }

# -----------------------------
# Run Tool
# -----------------------------

if __name__ == "__main__":
    print("=== Malicious & Phishing URL Detection Tool ===")
    url = input("Enter URL to scan: ").strip()

    if not url.startswith("http"):
        url = "http://" + url

    result = scan_url(url)

    print("\n--- Scan Report ---")
    print(f"URL: {result['url']}")
    print(f"Risk Level: {result['risk']}")
    print(f"Threat Score: {result['score']}/15")

    if result["reasons"]:
        print("\nReasons:")
        for r in result["reasons"]:
            print(f" - {r}")
    else:
        print("\nNo suspicious patterns detected.")
