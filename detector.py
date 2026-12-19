from feature_extraction import extract_features

def detect_url(url):

    if not url:
        return {
            "valid": False,
            "error": "Please enter a website URL."
        }

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    features = extract_features(url)

    score = 0
    reasons = []

    # 1. HTTP check
    if features["https"] == 0:
        score += 15
        reasons.append("Website does not use HTTPS.")

    # 2. IP address check
    if features["has_ip"] == 1:
        score += 25
        reasons.append("Website uses an IP address.")

    # 3. @ symbol check
    if features["has_at_symbol"] == 1:
        score += 20
        reasons.append("URL contains an unusual @ symbol.")

    # 4. Hyphen check
    if features["hyphen_count"] >= 3:
        score += 10
        reasons.append("Domain contains multiple hyphens.")

    # 5. URL length check
    if features["url_length"] > 75:
        score += 10
        reasons.append("URL is unusually long.")

    # 6. Suspicious keyword check
    if features["has_suspicious_keywords"] > 0:
        score += 15
        reasons.append(
            "Suspicious keywords found: " +
            ", ".join(features["found_keywords"])
        )

    # 7. Shortened URL check
    if features["is_shortened"] == 1:
        score += 20
        reasons.append("URL uses a shortened web address.")

    # 8. Subdomain check
    if features["subdomain_count"] >= 3:
        score += 10
        reasons.append("Website contains multiple subdomains.")

    # Maximum score
    score = min(score, 100)

    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Low Risk"

    if not reasons:
        reasons.append(
            "No suspicious patterns found in this basic URL analysis."
        )

    return {
        "valid": True,
        "url": url,
        "score": score,
        "status": status,
        "reasons": reasons,
        "features": features
    }
from urllib.parse import urlparse
import re

def check_website(url):

    score = 0
    reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # 1. Check HTTPS
    if parsed.scheme != "https":
        score += 15
        reasons.append("Website does not use HTTPS")

    # 2. Check IP address
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$",
                domain.split(":")[0]):
        score += 30
        reasons.append("Website uses an IP address")

    # 3. Check suspicious words
    suspicious_words = [
        "login", "verify", "update",
        "secure", "banking", "password",
        "free", "account", "free-prize"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 10
            reasons.append(
                "Suspicious keyword found: " + word
            )
            break

    # 4. Check URL length
    if len(url) > 75:
        score += 15
        reasons.append("URL is unusually long")

    # 5. Check special symbols
    if "@" in url:
        score += 20
        reasons.append("URL contains @ symbol")

    if "-" in domain:
        score += 10
        reasons.append("Domain contains hyphen")

    score = min(score, 100)

    if score >= 60:
        status = "Unsafe"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Safe"

    if not reasons:
        reasons.append("No suspicious patterns detected")

    return {
        "score": score,
        "status": status,
        "reasons": reasons
    }