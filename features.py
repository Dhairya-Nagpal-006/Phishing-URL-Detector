from __future__ import annotations

import re
from urllib.parse import urlparse

IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
KNOWN_SPECIAL_CHARS = set("=?&/:.-_@#%")
OBFUSCATION_TOKENS = ("%20", "%40", "%2f", "%3a", "%3d")

# Dropped LetterRatioInURL, SpacialCharRatioInURL, and DomainLength to reduce
# z-score saturation on short/clean real-world URLs outside PhiUSIIL.
URL_ONLY_FEATURES = [
    "URLLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "IsHTTPS",
]


def extract_url_features(url: str) -> dict[str, float | int]:
    cleaned = str(url).strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    parts = [part for part in host.split(".") if part]
    tld = parts[-1] if len(parts) >= 2 else ""

    url_len = len(cleaned)
    letters = sum(ch.isalpha() for ch in cleaned)
    digits = sum(ch.isdigit() for ch in cleaned)
    equals_cnt = cleaned.count("=")
    qmark_cnt = cleaned.count("?")
    amp_cnt = cleaned.count("&")

    other_special = sum(
        1 for ch in cleaned if not ch.isalnum() and ch not in KNOWN_SPECIAL_CHARS
    )

    lower_url = cleaned.lower()
    obfuscated_chars = sum(lower_url.count(tok) for tok in OBFUSCATION_TOKENS)
    has_obfuscation = int(obfuscated_chars > 0 or "@" in cleaned)
    subdomain_cnt = max(0, len(parts) - 2) if len(parts) >= 2 else 0

    return {
        "URLLength": url_len,
        "IsDomainIP": int(bool(IP_PATTERN.match(host))),
        "TLDLength": len(tld),
        "NoOfSubDomain": subdomain_cnt,
        "HasObfuscation": has_obfuscation,
        "NoOfObfuscatedChar": obfuscated_chars,
        "ObfuscationRatio": round(obfuscated_chars / url_len, 6) if url_len else 0.0,
        "NoOfLettersInURL": letters,
        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": round(digits / url_len, 6) if url_len else 0.0,
        "NoOfEqualsInURL": equals_cnt,
        "NoOfQMarkInURL": qmark_cnt,
        "NoOfAmpersandInURL": amp_cnt,
        "NoOfOtherSpecialCharsInURL": other_special,
        "IsHTTPS": int(parsed.scheme == "https"),
    }