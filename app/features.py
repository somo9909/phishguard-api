import math
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

BRANDS = ["amazon", "paypal", "google", "microsoft", "apple", "netflix", "sbi", "hdfc", "github", "instagram"]
SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update", "bank", "signin", "wallet", "kyc", "unlock"]
RISKY_TLDS = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".buzz", ".work", ".info", ".ru"}


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy to detect randomly generated domains (DGA)."""
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def has_spoofed_brand(domain: str) -> tuple[int, str]:
    """Detect if a major brand appears as a subdomain rather than the true root domain."""
    parts = domain.lower().split(".")
    if len(parts) <= 2:
        return 0, ""
    subdomains = ".".join(parts[:-2])
    for brand in BRANDS:
        if brand in subdomains:
            return 1, brand
    return 0, ""


def is_typosquatted_brand(domain: str) -> tuple[int, str]:
    """Detect lookalike brand domains like rnicrosoft.com or paypa1.com."""
    normalized = (
        domain.lower()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("0", "o")
        .replace("1", "l")
    )
    parts = normalized.split(".")
    root_name = parts[-2] if len(parts) >= 2 else normalized

    for brand in BRANDS:
        if root_name == brand and brand not in domain.lower():
            return 1, brand
        ratio = SequenceMatcher(None, root_name, brand).ratio()
        if 0.80 <= ratio < 1.0:
            return 1, brand
    return 0, ""


def has_risky_tld(domain: str) -> int:
    """Check if the domain ends with a TLD heavily abused in phishing campaigns."""
    lower_domain = domain.lower().split(":")[0]
    return 1 if any(lower_domain.endswith(tld) for tld in RISKY_TLDS) else 0


def extract_url_features(url: str) -> list[float]:
    """Convert a raw URL string into a 12-element numerical feature vector."""
    normalized_url = url if url.startswith(("http://", "https://")) else f"http://{url}"
    parsed = urlparse(normalized_url)
    domain = parsed.netloc

    has_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) else 0
    suspicious_count = sum(word in url.lower() for word in SUSPICIOUS_WORDS)
    spoofed, _ = has_spoofed_brand(domain)
    typosquatted, _ = is_typosquatted_brand(domain)

    return [
        len(url),                        # 1. Total URL length
        len(domain),                     # 2. Domain length
        url.count("."),                  # 3. Subdomain depth indicator
        url.count("-"),                  # 4. Hyphen count
        url.count("@"),                  # 5. '@' symbol redirect trick
        sum(c.isdigit() for c in url),   # 6. Digit count
        spoofed,                         # 7. Brand name hidden in subdomain
        typosquatted,                    # 8. Homoglyph / typosquatted root domain
        has_ip,                          # 9. Raw IP address
        suspicious_count,                # 10. Phishing bait keywords
        calculate_entropy(domain),       # 11. Domain randomness / entropy
        has_risky_tld(domain),           # 12. High-risk TLD indicator
    ]


def explain_url_risk(url: str) -> list[str]:
    """Generate human-readable security indicators explaining why a URL is risky."""
    normalized_url = url if url.startswith(("http://", "https://")) else f"http://{url}"
    parsed = urlparse(normalized_url)
    domain = parsed.netloc
    reasons = []

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        reasons.append("Uses raw IP address instead of a registered domain name")

    spoofed, spoof_brand = has_spoofed_brand(domain)
    if spoofed:
        reasons.append(f"Brand spoofing: '{spoof_brand}' hidden inside a subdomain")

    typosquatted, typo_brand = is_typosquatted_brand(domain)
    if typosquatted:
        reasons.append(f"Visual lookalike / typosquatting imitating '{typo_brand}'")

    if "@" in url:
        reasons.append("Contains '@' redirect obfuscation symbol")

    if has_risky_tld(domain):
        reasons.append("Hosted on a high-risk top-level domain (TLD)")

    matched_words = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if matched_words:
        reasons.append(f"Contains high-urgency bait keywords: {', '.join(matched_words)}")

    if calculate_entropy(domain) > 3.7:
        reasons.append("High domain character randomness (possible DGA domain)")

    if len(url) > 75:
        reasons.append("Abnormally long URL structure used to hide true destination")

    return reasons