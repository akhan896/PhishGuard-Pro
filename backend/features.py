"""
features.py — URL feature extraction for PhishGuard Pro
Extracts lexical, domain, security, and India-specific features.
"""

import re
import math
import socket
import hashlib
import logging
from urllib.parse import urlparse, parse_qs
from typing import Optional
from functools import lru_cache
from datetime import datetime, timezone

import tldextract
import requests
from cachetools import TTLCache

logger = logging.getLogger(__name__)

# ── Constants ──────────────────────────────────────────────────────────────────

SUSPICIOUS_TLDS = {
    "tk", "ml", "xyz", "gq", "cf", "top", "pw", "cc", "su",
    "ga", "icu", "buzz", "cyou", "rest", "hair", "beauty",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd",
    "goo.gl", "buff.ly", "adf.ly", "rebrand.ly", "short.io",
    "cutt.ly", "s.id", "clck.ru",
}

INDIAN_BRANDS = [
    "paypal", "apple", "google", "amazon",
    "sbi", "hdfc", "icici", "axis", "irctc",
    "uidai", "aadhaar", "paytm", "phonepe", "bhim",
    "npci", "epfo", "incometax", "policybazaar",
    "zerodha", "groww", "khanacademy", "bsnl", "jio",
    "airtel", "vodafone", "idea", "reliance", "tata",
    "nsdl", "digilocker", "cowin", "umang",
]

SUSPICIOUS_WORDS = [
    "verify", "confirm", "update", "suspend", "urgent",
    "immediate", "login", "secure", "account", "banking",
    "password", "credit", "debit", "otp", "kyc",
    "reactivate", "validate", "authorize", "alert",
]

HINDI_TRANSLITERATION_PATTERNS = [
    r"khata", r"paisa", r"rupay", r"rupee", r"bank",
    r"jama", r"bachat", r"loan", r"mudra", r"dhan",
    r"neft", r"rtgs", r"imps", r"upi",
]

# In-memory WHOIS cache (TTL 6 hours)
_whois_cache: TTLCache = TTLCache(maxsize=4096, ttl=21600)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((v / length) * math.log2(v / length) for v in freq.values())


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4/IPv6 address."""
    try:
        socket.inet_pton(socket.AF_INET, hostname)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, hostname)
        return True
    except OSError:
        return False


def _get_domain_age_days(domain: str) -> int:
    """Return domain age in days from WHOIS, -1 on failure."""
    cached = _whois_cache.get(domain)
    if cached is not None:
        return cached

    try:
        import whois  # type: ignore
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation is None:
            _whois_cache[domain] = -1
            return -1
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - creation).days
        _whois_cache[domain] = age
        return age
    except Exception:
        _whois_cache[domain] = -1
        return -1


def _count_redirects(url: str, max_hops: int = 5) -> int:
    """Follow redirects and return hop count."""
    try:
        resp = requests.head(url, allow_redirects=True, timeout=5)
        return len(resp.history)
    except Exception:
        return 0


# ── Main feature extractor ─────────────────────────────────────────────────────

def extract_url_features(url: str) -> dict:
    """
    Extract a comprehensive feature dictionary from a URL.

    Returns a flat dict of numeric/boolean features suitable for ML inference.
    """
    features: dict = {}

    # ── Parse URL ────────────────────────────────────────────────────────────
    try:
        parsed = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url)
    except Exception:
        parsed = urlparse("")

    scheme = parsed.scheme or ""
    netloc = parsed.netloc or ""
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    ext = tldextract.extract(url)
    subdomain = ext.subdomain or ""
    domain_name = ext.domain or ""
    tld = ext.suffix or ""
    registered_domain = ext.top_domain_under_public_suffix or ""

    # ── 1. Lexical features ───────────────────────────────────────────────────
    features["url_length"]          = len(url)
    features["num_dots"]            = url.count(".")
    features["num_hyphens"]         = url.count("-")
    features["num_underscores"]     = url.count("_")
    features["num_slashes"]         = url.count("/")
    features["num_question_marks"]  = url.count("?")
    features["num_equal_signs"]     = url.count("=")
    features["num_at_symbols"]      = url.count("@")
    features["num_percent_signs"]   = url.count("%")
    features["has_ip_address"]      = int(_is_ip_address(hostname))
    features["has_port_number"]     = int(parsed.port is not None)
    features["path_length"]         = len(path)
    features["query_length"]        = len(query)
    features["fragment_length"]     = len(fragment)
    features["num_query_params"]    = len(parse_qs(query))
    features["num_digits_in_url"]   = sum(c.isdigit() for c in url)

    # ── 2. Domain features ────────────────────────────────────────────────────
    subdomains = [s for s in subdomain.split(".") if s] if subdomain else []
    features["subdomain_count"]     = len(subdomains)
    features["domain_length"]       = len(domain_name)
    features["tld_suspicious"]      = int(tld.lower() in SUSPICIOUS_TLDS)
    features["domain_entropy"]      = round(_shannon_entropy(domain_name), 4)
    features["netloc_entropy"]      = round(_shannon_entropy(netloc), 4)

    # Brand keyword checks
    full_url_lower = url.lower()
    has_brand      = any(b in full_url_lower for b in INDIAN_BRANDS)
    brand_subdomain = any(b in subdomain.lower() for b in INDIAN_BRANDS)
    brand_path      = any(b in path.lower() for b in INDIAN_BRANDS)
    # Brand in domain BUT not the actual brand domain → impersonation
    brand_domain    = any(b in domain_name.lower() for b in INDIAN_BRANDS)

    features["domain_has_brand_keyword"]  = int(has_brand)
    features["brand_in_subdomain"]        = int(brand_subdomain)
    features["brand_in_path"]             = int(brand_path)
    features["brand_in_domain"]           = int(brand_domain)

    # Domain age (skip in fast mode to avoid latency; returns -1 on error)
    features["domain_age_days"]     = _get_domain_age_days(registered_domain) if registered_domain else -1

    # ── 3. Security features ──────────────────────────────────────────────────
    features["has_https"]           = int(scheme == "https")
    features["uses_url_shortener"]  = int(registered_domain in URL_SHORTENERS)
    features["redirect_count"]      = _count_redirects(url)

    suspicious_word_count = sum(w in full_url_lower for w in SUSPICIOUS_WORDS)
    features["has_suspicious_words"]    = int(suspicious_word_count > 0)
    features["suspicious_word_count"]   = suspicious_word_count

    # SSL mismatch heuristic: brand keyword in URL but HTTPS missing
    features["ssl_cert_mismatch"]   = int(has_brand and scheme != "https")

    # ── 4. India-specific features ────────────────────────────────────────────
    features["targets_indian_brand"]            = int(has_brand)
    hindi_matches                               = sum(bool(re.search(p, full_url_lower)) for p in HINDI_TRANSLITERATION_PATTERNS)
    features["contains_hindi_transliteration"]  = int(hindi_matches > 0)
    features["hindi_pattern_count"]             = hindi_matches
    # .in TLD spoof: misspellings like .1n  .ln  .lin
    features["uses_indian_tld_spoof"]           = int(bool(re.search(r"\.(1n|ln|lin|iN)\b", url)))

    return features


def get_india_specific_flags(url: str, features: Optional[dict] = None) -> list[str]:
    """
    Return a list of human-readable India-specific warning strings for a URL.
    Optionally re-use already-extracted features dict to avoid duplicate work.
    """
    f = features or extract_url_features(url)
    flags = []
    url_lower = url.lower()

    for brand in INDIAN_BRANDS:
        if brand in url_lower:
            flags.append(f"{brand.upper()} brand impersonation detected")

    if f.get("domain_age_days", -1) != -1 and 0 <= f["domain_age_days"] <= 30:
        flags.append(f"Domain registered only {f['domain_age_days']} day(s) ago")

    if f.get("contains_hindi_transliteration"):
        flags.append("Hindi transliteration pattern detected in URL")

    if f.get("uses_indian_tld_spoof"):
        flags.append("Possible .IN TLD spoofing detected")

    if f.get("ssl_cert_mismatch"):
        flags.append("Indian bank/payment brand without HTTPS — high risk")

    return flags


def build_human_reasons(url: str, features: Optional[dict] = None) -> list[str]:
    """
    Build a human-readable reason list from URL features.
    """
    f = features or extract_url_features(url)
    reasons = []

    if f.get("has_ip_address"):
        reasons.append("IP address used as hostname")
    if f.get("tld_suspicious"):
        reasons.append(f"Suspicious TLD detected")
    if f.get("url_length", 0) > 75:
        reasons.append(f"Unusually long URL ({f['url_length']} chars)")
    if f.get("domain_entropy", 0) > 3.8:
        reasons.append(f"High domain entropy ({f['domain_entropy']:.2f}) — possible random/generated domain")
    if not f.get("has_https"):
        reasons.append("No HTTPS — insecure connection")
    if f.get("has_suspicious_words"):
        reasons.append("Suspicious keywords in URL (verify/confirm/update/otp…)")
    if f.get("brand_in_path"):
        reasons.append("Brand keyword found in URL path")
    if f.get("brand_in_subdomain"):
        reasons.append("Brand keyword found in subdomain")
    if f.get("uses_url_shortener"):
        reasons.append("URL shortener service used to hide true destination")
    if f.get("redirect_count", 0) >= 2:
        reasons.append(f"Multiple redirects detected ({f['redirect_count']} hops)")
    if f.get("num_at_symbols", 0) > 0:
        reasons.append("@ symbol in URL — possible credential injection")
    if 0 <= f.get("domain_age_days", -1) <= 30:
        reasons.append(f"Very new domain (registered {f['domain_age_days']} days ago)")
    if f.get("ssl_cert_mismatch"):
        reasons.append("Financial brand URL without valid HTTPS")

    return reasons
