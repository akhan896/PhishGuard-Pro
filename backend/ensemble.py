"""
ensemble.py — PhishGuard Pro ensemble predictor
Combines URL ML model, BERT email classifier, and VirusTotal API.
"""

import os
import time
import uuid
import logging
from datetime import datetime, timezone
from typing import Optional

import requests as _requests
import numpy as np

from features import extract_url_features, get_india_specific_flags, build_human_reasons

logger = logging.getLogger(__name__)

# Risk level thresholds
_RISK_THRESHOLDS = [
    (0.85, "critical"),
    (0.60, "high"),
    (0.30, "suspicious"),
    (0.00, "safe"),
]

# Lazy-loaded URL model
_url_model = None


def _load_url_model():
    """Load the saved Random Forest / ensemble URL model."""
    global _url_model
    if _url_model is not None:
        return _url_model

    import joblib
    from pathlib import Path

    model_path = Path(__file__).parent / "saved_models" / "rf_url_model.pkl"
    if model_path.exists():
        logger.info(f"Loading URL model from {model_path}")
        _url_model = joblib.load(str(model_path))
    else:
        logger.warning(
            "URL model not found at saved_models/rf_url_model.pkl. "
            "Using heuristic fallback. Run train_url_model.py to train."
        )
        _url_model = None  # will use heuristic

    return _url_model


def _heuristic_url_score(features: dict) -> float:
    """Simple heuristic fallback when model is not trained yet."""
    score = 0.0
    if features.get("has_ip_address"):       score += 0.25
    if features.get("tld_suspicious"):       score += 0.20
    if features.get("has_suspicious_words"): score += 0.15
    if not features.get("has_https"):        score += 0.10
    if features.get("brand_in_subdomain"):   score += 0.20
    if features.get("brand_in_path"):        score += 0.10
    if features.get("uses_url_shortener"):   score += 0.15
    if features.get("domain_entropy", 0) > 3.8: score += 0.10
    if 0 <= features.get("domain_age_days", -1) <= 30: score += 0.25
    return float(np.clip(score, 0.0, 1.0))


_FEATURE_ORDER = [
    "url_length", "num_dots", "num_hyphens", "num_underscores", "num_slashes",
    "num_question_marks", "num_equal_signs", "num_at_symbols", "num_percent_signs",
    "has_ip_address", "has_port_number", "path_length", "query_length",
    "fragment_length", "num_query_params", "num_digits_in_url",
    "subdomain_count", "domain_length", "tld_suspicious", "domain_entropy",
    "netloc_entropy", "domain_has_brand_keyword", "brand_in_subdomain",
    "brand_in_path", "brand_in_domain", "domain_age_days",
    "has_https", "uses_url_shortener", "redirect_count", "has_suspicious_words",
    "suspicious_word_count", "ssl_cert_mismatch",
    "targets_indian_brand", "contains_hindi_transliteration",
    "hindi_pattern_count", "uses_indian_tld_spoof",
]


def _predict_url_score(url: str) -> tuple[float, dict]:
    """Return (phishing_prob, features_dict)."""
    features = extract_url_features(url)
    model = _load_url_model()

    if model is None:
        score = _heuristic_url_score(features)
        return score, features

    try:
        feature_vector = np.array(
            [features.get(k, 0) for k in _FEATURE_ORDER], dtype=np.float64
        ).reshape(1, -1)
        proba = model.predict_proba(feature_vector)[0]
        # Class 1 = phishing
        score = float(proba[1]) if len(proba) > 1 else float(proba[0])
        return np.clip(score, 0.0, 1.0), features
    except Exception as e:
        logger.error(f"URL model inference failed: {e}")
        return _heuristic_url_score(features), features


def _query_virustotal(url: str) -> float:
    """Query VirusTotal API v3. Returns ratio of malicious engines (0–1)."""
    vt_key = os.environ.get("VT_API_KEY", "")
    if not vt_key:
        return 0.5  # neutral when no key

    import base64
    url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
    headers = {"x-apikey": vt_key}

    try:
        resp = _requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=8,
        )
        if resp.status_code == 404:
            # submit first
            _requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=8,
            )
            return 0.5
        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        return float(np.clip(malicious / total, 0.0, 1.0))
    except Exception as e:
        logger.warning(f"VirusTotal query failed: {e}")
        return 0.5


def _map_risk(score: float) -> str:
    for threshold, level in _RISK_THRESHOLDS:
        if score >= threshold:
            return level
    return "safe"


# ── Main ensemble class ────────────────────────────────────────────────────────

class PhishGuardEnsemble:
    """
    Ensemble predictor combining:
      - Random Forest URL model (50 %)
      - DistilBERT email classifier (30 %)
      - VirusTotal API (20 %)
    """

    def predict(
        self,
        url: str,
        email_subject: Optional[str] = None,
        email_body: Optional[str] = None,
    ) -> dict:
        t0 = time.perf_counter()

        # 1. URL model
        url_score, features = _predict_url_score(url)
        logger.debug(f"URL score: {url_score:.3f}")

        # 2. Email classifier
        if email_subject or email_body:
            try:
                from bert_classifier import predict_email
                email_score = predict_email(
                    email_subject or "", email_body or ""
                )
            except Exception as e:
                logger.warning(f"BERT email classifier failed: {e}")
                email_score = 0.5
        else:
            email_score = 0.5  # neutral

        # 3. VirusTotal
        vt_score = _query_virustotal(url)

        # 4. Weighted ensemble
        final_score = (
            0.5 * url_score +
            0.3 * email_score +
            0.2 * vt_score
        )
        final_score = float(np.clip(final_score, 0.0, 1.0))

        # 5. Reasons & flags
        reasons = build_human_reasons(url, features)
        india_flags = get_india_specific_flags(url, features)

        # 6. Verdict
        risk_level = _map_risk(final_score)
        verdict = "phishing" if final_score >= 0.5 else "safe"
        if 0.3 <= final_score < 0.5:
            verdict = "suspicious"

        elapsed_ms = (time.perf_counter() - t0) * 1000

        return {
            "verdict": verdict,
            "confidence": round(final_score, 4),
            "url_score": round(float(url_score), 4),
            "email_score": round(float(email_score), 4),
            "virustotal_score": round(float(vt_score), 4),
            "risk_level": risk_level,
            "reasons": reasons,
            "india_specific_flags": india_flags,
            "scan_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "inference_ms": round(elapsed_ms, 2),
        }


# Singleton
_ensemble_instance: Optional[PhishGuardEnsemble] = None


def get_ensemble() -> PhishGuardEnsemble:
    global _ensemble_instance
    if _ensemble_instance is None:
        _ensemble_instance = PhishGuardEnsemble()
        # Warm up URL model loading
        _load_url_model()
    return _ensemble_instance
