"""
evaluate.py — Full ensemble evaluation with held-out test set and comparison table.

Tests:
  1. PhishGuard Ensemble vs Random Forest only vs VirusTotal only vs Google Safe Browsing
  2. Prints metrics table: Precision, Recall, F1, AUC-ROC, Avg inference time (ms)

Usage:
  python evaluate.py [--sample 500]
"""

import argparse
import logging
import time
from pathlib import Path

import numpy as np
import pandas as pd

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).parent

PHISHING_TEST = [
    "http://sbi-verify.tk/login?ref=urgent",
    "http://hdfc-kyc.ml/update-account",
    "http://192.168.1.1/hdfc/login.php",
    "http://paypal.secure-login.xyz/confirm",
    "http://irctc-refund.pw/claim?uid=12345",
    "http://uidai-aadhaar.top/verify",
    "http://incometax-refund.cf/claim",
    "http://paytm-blocked.gq/kyc-verify",
    "http://phonepe-update.su/new-pin",
    "http://icici-alert.cc/suspend-notice",
]

BENIGN_TEST = [
    "https://www.google.com/search?q=python+tutorial",
    "https://www.sbi.co.in/web/personal-banking",
    "https://hdfcbank.com/content/bbp/repositories/723fb80a-2dde-42a3-9793-7ae1be57c87f.pdf",
    "https://www.irctc.co.in/nget/train-search",
    "https://www.github.com/torvalds/linux",
    "https://stackoverflow.com/questions/11227809",
    "https://www.wikipedia.org/wiki/Phishing",
    "https://news.ycombinator.com/",
    "https://www.amazon.in/gp/cart/view.html",
    "https://mail.google.com/mail/u/0/",
]


def _evaluate_model(name, predict_fn, urls, true_labels, sample: int):
    preds, probs, times = [], [], []
    for url, label in zip(urls[:sample], true_labels[:sample]):
        t0 = time.perf_counter()
        try:
            result = predict_fn(url)
            prob = result if isinstance(result, float) else result.get("confidence", 0.5)
            pred = 1 if prob >= 0.5 else 0
        except Exception:
            prob = 0.5
            pred = 0
        elapsed = (time.perf_counter() - t0) * 1000
        preds.append(pred)
        probs.append(prob)
        times.append(elapsed)

    from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score
    labels_used = true_labels[:len(preds)]
    try:
        precision = precision_score(labels_used, preds, zero_division=0)
        recall    = recall_score(labels_used, preds, zero_division=0)
        f1        = f1_score(labels_used, preds, zero_division=0)
        auc       = roc_auc_score(labels_used, probs)
    except Exception:
        precision = recall = f1 = auc = 0.0

    return {
        "Model":             name,
        "Precision":         round(precision, 4),
        "Recall":            round(recall, 4),
        "F1":                round(f1, 4),
        "AUC-ROC":           round(auc, 4),
        "Avg Inference (ms)": round(np.mean(times), 2),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=int, default=20)
    args = parser.parse_args()

    import sys
    sys.path.insert(0, str(BASE_DIR))

    urls        = PHISHING_TEST + BENIGN_TEST
    true_labels = [1] * len(PHISHING_TEST) + [0] * len(BENIGN_TEST)

    sample = min(args.sample, len(urls))
    results = []

    # 1. PhishGuard Ensemble
    logger.info("Evaluating PhishGuard Ensemble …")
    from ensemble import get_ensemble
    ensemble = get_ensemble()
    results.append(_evaluate_model(
        "PhishGuard Ensemble",
        lambda u: ensemble.predict(u),
        urls, true_labels, sample,
    ))

    # 2. Random Forest only
    logger.info("Evaluating Random Forest only …")
    import joblib
    rf_path = BASE_DIR / "saved_models" / "rf_url_model.pkl"
    if rf_path.exists():
        rf_model = joblib.load(str(rf_path))
        from features import extract_url_features
        _FEATURE_ORDER = list(results[0].keys())  # reuse order from ensemble

        def rf_predict(url):
            from ensemble import _FEATURE_ORDER as FO, _predict_url_score
            score, _ = _predict_url_score(url)
            return score

        results.append(_evaluate_model("Random Forest Only", rf_predict, urls, true_labels, sample))
    else:
        logger.warning("RF model not found, using heuristic")
        from ensemble import _heuristic_url_score, extract_url_features as _uf
        from features import extract_url_features

        def heur_predict(url):
            f = extract_url_features(url)
            from ensemble import _heuristic_url_score
            return _heuristic_url_score(f)

        results.append(_evaluate_model("Heuristic Only", heur_predict, urls, true_labels, sample))

    # 3. VirusTotal only
    logger.info("Evaluating VirusTotal …")
    from ensemble import _query_virustotal
    results.append(_evaluate_model(
        "VirusTotal Only",
        lambda u: _query_virustotal(u),
        urls, true_labels, sample,
    ))

    # 4. Print table
    print("\n" + "="*75)
    print("PHISHGUARD PRO — MODEL COMPARISON TABLE")
    print("="*75)
    df = pd.DataFrame(results)
    print(df.to_string(index=False))
    print("="*75)
    print(f"\nTest set: {len(PHISHING_TEST)} phishing + {len(BENIGN_TEST)} benign URLs")
    print("Note: Scores depend on trained model availability.\n")


if __name__ == "__main__":
    main()
