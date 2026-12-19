from flask import Flask, render_template, request
from urllib.parse import urlparse
import ipaddress


from urllib.parse import urlparse
import re

def analyze_url(url):
    score = 0
    reasons = []

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]

    trusted_sites = [
        "google.com",
        "youtube.com",
        "wikipedia.org",
        "microsoft.com",
        "github.com",
        "amazon.in",
        "flipkart.com",
        "india.gov.in"
    ]

    trusted = any(
        domain == site or domain.endswith("." + site)
        for site in trusted_sites
    )

    if not domain or "." not in domain:
        score += 50
        reasons.append("Invalid domain")

    if domain.endswith(".example.com") or domain == "example.com":
        score += 70
        reasons.append("Reserved fake testing domain")

    keywords = [
        "login", "verify", "password", "bank",
        "free", "winner", "gift", "secure",
        "account", "payment", "update"
    ]

    for word in keywords:
        if word in domain:
            score += 15
            reasons.append("Suspicious keyword: " + word)

    if domain.count("-") >= 2:
        score += 20
        reasons.append("Multiple hyphens in domain")

    if parsed.scheme == "http":
        score += 10
        reasons.append("Website does not use HTTPS")

    if re.search(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 30
        reasons.append("IP address used as domain")

    if len(url) > 100:
        score += 15
        reasons.append("Unusually long URL")

    if not trusted and score < 20:
        score = 20
        reasons.append("Unknown domain - needs verification")

    score = min(score, 100)

    if score >= 50:
        status = "HIGH RISK"
    elif score >= 20:
        status = "SUSPICIOUS"
    else:
        status = "SAFE"

    if not reasons:
        reasons.append("No suspicious patterns detected")

    return status, score, reasons
app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/detect", methods=["POST"])
def detect():

    url = request.form.get("url", "").strip()
    status, risk_score, reasons = analyze_url(url)

    if not url:
        return render_template(
            "result.html",
            url="",
            status="Invalid",
            risk_score=0,
            reasons=["Please enter a website URL."]
        )

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname

    risk_score = 0
    reasons = []

    if not domain:
        return render_template(
            "result.html",
            url=url,
            status="Invalid",
            risk_score=0,
            reasons=["Invalid website URL."]
        )

    # Check HTTPS
    if parsed.scheme == "http":
        risk_score += 25
        reasons.append("Website does not use HTTPS.")

    # Check IP address
    try:
        ipaddress.ip_address(domain)
        risk_score += 30
        reasons.append("Website uses an IP address instead of a domain name.")
    except ValueError:
        pass

    # Check suspicious keywords
    suspicious_words = [
        "login", "verify", "account", "password",
        "banking", "secure", "update", "confirm", "free-prize", "prize",
    ]

    for word in suspicious_words:
        if word in url.lower():
            risk_score += 40
            reasons.append("Suspicious keyword found: " + word)

    # Check long URL
    if len(url) > 75:
        risk_score += 15
        reasons.append("URL is unusually long.")

    # Check @ symbol
    if "@" in url:
        risk_score += 25
        reasons.append("URL contains an @ symbol.")

    # Limit risk score
    risk_score = min(risk_score, 100)

    # Determine website status
    if risk_score >= 50:
        status = "Suspicious"
    else:
        status = "Safe"

    if not reasons:
        reasons.append("No suspicious patterns detected by these basic checks.")

    return render_template(
        "result.html",
        url=url,
        status=status,
        risk_score=risk_score,
        reasons=reasons
    )


if __name__ == "__main__":
    app.run(debug=True)