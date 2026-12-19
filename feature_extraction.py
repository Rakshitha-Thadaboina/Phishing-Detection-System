from urllib.parse import urlparse
import ipaddress
import re

def extract_features(url):

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    # Check whether domain is an IP address
    try:
        ipaddress.ip_address(domain)
        has_ip = 1
    except ValueError:
        has_ip = 0

    # Count subdomains
    parts = domain.split(".")
    subdomain_count = max(0, len(parts) - 2)

    # Count digits in URL
    digit_count = sum(char.isdigit() for char in url)

    # Suspicious words
    keywords = [
        "login", "verify", "password",
        "banking", "account", "secure",
        "update", "confirm"
    ]

    found_keywords = [
        word for word in keywords if word in url.lower()
    ]

    # Shortened URL services
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "ow.ly"
    ]

    is_shortened = domain.lower() in shorteners

    # Extract URL features
    features = {
        "url_length": len(url),
        "domain_length": len(domain),
        "https": 1 if parsed.scheme == "https" else 0,
        "has_ip": has_ip,
        "has_at_symbol": 1 if "@" in url else 0,
        "hyphen_count": domain.count("-"),
        "subdomain_count": subdomain_count,
        "digit_count": digit_count,
        "has_suspicious_keywords": len(found_keywords),
        "is_shortened": int(is_shortened),
        "path_length": len(parsed.path),
        "query_count": len(parsed.query.split("&")) if parsed.query else 0,
        "found_keywords": found_keywords
    }

    return features