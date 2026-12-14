import math
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy to detect randomly generated domains (DGA)."""
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def has_spoofed_brand(domain: str) -> int:
    """Detect if a major brand appears as a subdomain rather than the true root domain."""
    brands = ["amazon", "paypal", "google", "microsoft", "apple", "netflix", "sbi", "hdfc"]
    parts = domain.lower().split(".")
    if len(parts) <= 2:
        return 0
    subdomains = ".".join(parts[:-2])
    return 1 if any(brand in subdomains for brand in brands) else 0


def is_typosquatted_brand(domain: str) -> int:
    """Detect lookalike brand domains like rnicrosoft.com or paypa1.com."""
    brands = ["amazon", "paypal", "google", "microsoft", "apple", "netflix", "github"]
    normalized = (
        domain.lower()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("0", "o")
        .replace("1", "l")
    )
    parts = normalized.split(".")
    root_name = parts[-2] if len(parts) >= 2 else normalized

    for brand in brands:
        if root_name == brand and brand not in domain.lower():
            return 1
        ratio = SequenceMatcher(None, root_name, brand).ratio()
        if 0.80 <= ratio < 1.0:
            return 1
    return 0


def extract_url_features(url: str) -> list[float]:
    """Convert a raw URL string into an 11-element numerical feature vector."""
    normalized_url = url if url.startswith(("http://", "https://")) else f"http://{url}"
    parsed = urlparse(normalized_url)
    domain = parsed.netloc

    has_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) else 0
    suspicious_words = sum(
        word in url.lower()
        for word in ["login", "verify", "secure", "account", "update", "bank", "signin"]
    )

    return [
        len(url),                        # 1. Total URL length
        len(domain),                     # 2. Domain length
        url.count("."),                  # 3. Subdomain depth indicator
        url.count("-"),                  # 4. Hyphen count
        url.count("@"),                  # 5. '@' symbol redirect trick
        sum(c.isdigit() for c in url),   # 6. Digit count
        has_spoofed_brand(domain),       # 7. Brand name hidden in subdomain
        is_typosquatted_brand(domain),   # 8. Homoglyph / typosquatted root domain
        has_ip,                          # 9. Raw IP address
        suspicious_words,                # 10. Phishing bait keywords
        calculate_entropy(domain),       # 11. Domain randomness / entropy
    ]