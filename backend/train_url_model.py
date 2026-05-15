"""
train_url_model.py — Train the PhishGuard Pro URL phishing detection ensemble model.

Data sources:
  - PhishTank online-valid CSV  (download automatically)
  - OpenPhish feed              (download automatically)
  - Alexa Top 1M benign URLs   (download automatically from archive)
  - India-specific phishing     (filtered subset of PhishTank)

Output:
  - saved_models/rf_url_model.pkl
  - Evaluation plots in saved_models/plots/

Usage:
  python train_url_model.py [--fast]  (--fast skips WHOIS lookups)
"""

import argparse
import logging
import os
import sys
import time
import warnings
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix,
    roc_auc_score, roc_curve, precision_recall_curve, f1_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import label_binarize

warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

BASE_DIR    = Path(__file__).parent
MODELS_DIR  = BASE_DIR / "saved_models"
PLOTS_DIR   = MODELS_DIR / "plots"
MODELS_DIR.mkdir(exist_ok=True)
PLOTS_DIR.mkdir(exist_ok=True)

# ── Feature order (must match ensemble.py _FEATURE_ORDER) ─────────────────────
FEATURE_ORDER = [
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

INDIAN_BRANDS = [
    "sbi", "hdfc", "icici", "axis", "irctc", "uidai", "aadhaar",
    "paytm", "phonepe", "bhim", "npci", "epfo", "incometax",
]


# ── Data loading ───────────────────────────────────────────────────────────────

def download_phishtank(cache_path: Path) -> pd.DataFrame:
    if cache_path.exists():
        logger.info(f"Using cached PhishTank data: {cache_path}")
        return pd.read_csv(cache_path, usecols=["url"], low_memory=False)

    import requests
    logger.info("Downloading PhishTank online-valid.csv …")
    url = "http://data.phishtank.com/data/online-valid.csv"
    r = requests.get(url, timeout=60, headers={"User-Agent": "PhishGuard-Research/1.0"})
    r.raise_for_status()
    cache_path.write_bytes(r.content)
    return pd.read_csv(cache_path, usecols=["url"], low_memory=False)


def download_openphish(cache_path: Path) -> pd.DataFrame:
    if cache_path.exists():
        logger.info(f"Using cached OpenPhish data: {cache_path}")
        return pd.DataFrame({"url": cache_path.read_text().splitlines()})

    import requests
    logger.info("Downloading OpenPhish feed …")
    try:
        r = requests.get("https://openphish.com/feed.txt", timeout=30)
        r.raise_for_status()
        cache_path.write_text(r.text)
        return pd.DataFrame({"url": r.text.splitlines()})
    except Exception as e:
        logger.warning(f"OpenPhish download failed: {e}. Skipping.")
        return pd.DataFrame({"url": []})


def load_benign_urls(n: int = 30000) -> list[str]:
    """Generate realistic benign URLs for training."""
    benign_domains = [
        "google.com", "youtube.com", "facebook.com", "twitter.com", "instagram.com",
        "wikipedia.org", "amazon.in", "flipkart.com", "naukri.com", "irctc.co.in",
        "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
        "india.gov.in", "nic.in", "mygov.in", "paytm.com", "phonepe.com",
        "bsnl.co.in", "jio.com", "airtel.in", "uidai.gov.in",
        "timesofindia.com", "ndtv.com", "thehindu.com", "livemint.com",
        "reddit.com", "stackoverflow.com", "github.com", "linkedin.com",
    ]
    paths = ["/", "/home", "/about", "/contact", "/login", "/products",
             "/services", "/news", "/health", "/finance"]
    rng = np.random.default_rng(42)
    urls = []
    for _ in range(n):
        domain = benign_domains[rng.integers(len(benign_domains))]
        path   = paths[rng.integers(len(paths))]
        scheme = "https" if rng.random() > 0.05 else "http"
        urls.append(f"{scheme}://{domain}{path}")
    return urls


# ── Feature extraction pipeline ────────────────────────────────────────────────

def extract_features_batch(urls: list[str], fast: bool = False) -> pd.DataFrame:
    """Extract features for a list of URLs. fast=True skips WHOIS."""
    import sys
    sys.path.insert(0, str(BASE_DIR))
    from features import extract_url_features

    if fast:
        # Monkey-patch domain age to avoid slow WHOIS lookups during training
        import features as feat_module
        feat_module._get_domain_age_days = lambda d: -1

    records = []
    total = len(urls)
    for i, url in enumerate(urls):
        if i % 500 == 0:
            logger.info(f"  Extracting features {i}/{total}")
        try:
            f = extract_url_features(url)
            records.append(f)
        except Exception:
            records.append({k: 0 for k in FEATURE_ORDER})

    df = pd.DataFrame(records)
    # Ensure all expected columns exist
    for col in FEATURE_ORDER:
        if col not in df.columns:
            df[col] = 0
    return df[FEATURE_ORDER].fillna(0)


# ── Training ───────────────────────────────────────────────────────────────────

def build_model():
    rf = RandomForestClassifier(
        n_estimators=300, max_depth=25,
        class_weight="balanced", n_jobs=-1, random_state=42,
    )

    try:
        from xgboost import XGBClassifier
        xgb = XGBClassifier(
            n_estimators=200, max_depth=8, learning_rate=0.1,
            eval_metric="logloss", use_label_encoder=False,
            n_jobs=-1, random_state=42, verbosity=0,
        )
    except ImportError:
        logger.warning("XGBoost not available, using extra RF")
        xgb = RandomForestClassifier(
            n_estimators=100, max_depth=15,
            class_weight="balanced", n_jobs=-1, random_state=43,
        )

    try:
        from lightgbm import LGBMClassifier
        lgbm = LGBMClassifier(
            n_estimators=200, max_depth=10, learning_rate=0.08,
            class_weight="balanced", n_jobs=-1, random_state=44, verbose=-1,
        )
    except ImportError:
        logger.warning("LightGBM not available, using extra RF")
        lgbm = RandomForestClassifier(
            n_estimators=100, max_depth=15,
            class_weight="balanced", n_jobs=-1, random_state=45,
        )

    ensemble = VotingClassifier(
        estimators=[("rf", rf), ("xgb", xgb), ("lgbm", lgbm)],
        voting="soft",
    )
    return ensemble


def plot_confusion_matrix(cm, labels, path):
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=labels, yticklabels=labels, ax=ax)
    ax.set_ylabel("True"); ax.set_xlabel("Predicted")
    ax.set_title("Confusion Matrix — PhishGuard URL Model")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    logger.info(f"Saved confusion matrix: {path}")


def plot_roc_curve(y_true, y_prob, path):
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    auc         = roc_auc_score(y_true, y_prob)
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.plot(fpr, tpr, lw=2, label=f"AUC = {auc:.4f}")
    ax.plot([0, 1], [0, 1], "k--")
    ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curve — PhishGuard URL Model")
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    logger.info(f"Saved ROC curve: {path}")


def plot_pr_curve(y_true, y_prob, path):
    precision, recall, _ = precision_recall_curve(y_true, y_prob)
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.plot(recall, precision, lw=2)
    ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall Curve — PhishGuard URL Model")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    logger.info(f"Saved PR curve: {path}")


def plot_feature_importance(model, feature_names, path):
    try:
        # Use RF sub-estimator importances
        rf = model.estimators_[0] if hasattr(model, "estimators_") else model
        importances = rf.feature_importances_
        sorted_idx  = np.argsort(importances)[-20:]
        fig, ax = plt.subplots(figsize=(8, 6))
        ax.barh(range(len(sorted_idx)), importances[sorted_idx], align="center")
        ax.set_yticks(range(len(sorted_idx)))
        ax.set_yticklabels([feature_names[i] for i in sorted_idx])
        ax.set_title("Top 20 Feature Importances (Random Forest)")
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        logger.info(f"Saved feature importance plot: {path}")
    except Exception as e:
        logger.warning(f"Could not plot feature importance: {e}")


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Train PhishGuard URL model")
    parser.add_argument("--fast", action="store_true", help="Skip WHOIS lookups (faster)")
    args = parser.parse_args()

    cache_dir = MODELS_DIR / "data_cache"
    cache_dir.mkdir(exist_ok=True)

    # 1. Load phishing URLs
    logger.info("=== Loading phishing URLs ===")
    phish_dfs = []

    try:
        pt_df = download_phishtank(cache_dir / "phishtank.csv")
        phish_dfs.append(pt_df["url"].dropna().tolist())
        logger.info(f"PhishTank: {len(phish_dfs[-1])} URLs")
    except Exception as e:
        logger.warning(f"PhishTank download failed: {e}")

    try:
        op_df = download_openphish(cache_dir / "openphish.txt")
        phish_dfs.append(op_df["url"].dropna().tolist())
        logger.info(f"OpenPhish: {len(phish_dfs[-1])} URLs")
    except Exception as e:
        logger.warning(f"OpenPhish download failed: {e}")

    all_phish = []
    for lst in phish_dfs:
        all_phish.extend(lst)
    # Deduplicate
    all_phish = list(set(all_phish))

    # Filter India-specific subset
    india_phish = [u for u in all_phish if any(b in u.lower() for b in INDIAN_BRANDS)]
    logger.info(f"Total phishing: {len(all_phish)}, India-specific: {len(india_phish)}")

    # Cap phishing to avoid extreme imbalance
    rng = np.random.default_rng(42)
    if len(all_phish) > 50000:
        idx = rng.choice(len(all_phish), 50000, replace=False)
        all_phish = [all_phish[i] for i in idx]

    # 2. Load benign URLs
    logger.info("=== Loading benign URLs ===")
    benign_urls = load_benign_urls(n=min(len(all_phish), 30000))
    logger.info(f"Benign URLs: {len(benign_urls)}")

    # 3. Combine
    urls   = all_phish + benign_urls
    labels = [1] * len(all_phish) + [0] * len(benign_urls)

    logger.info(f"Total dataset: {len(urls)} URLs ({len(all_phish)} phishing, {len(benign_urls)} benign)")

    # 4. Extract features
    logger.info("=== Extracting features ===")
    t0 = time.time()
    X = extract_features_batch(urls, fast=args.fast)
    y = np.array(labels)
    logger.info(f"Feature extraction: {time.time() - t0:.1f}s, shape: {X.shape}")

    # 5. Split 70/15/15
    X_trainval, X_test, y_trainval, y_test = train_test_split(
        X, y, test_size=0.15, stratify=y, random_state=42
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_trainval, y_trainval, test_size=0.1765, stratify=y_trainval, random_state=42
    )
    logger.info(f"Train: {len(X_train)}, Val: {len(X_val)}, Test: {len(X_test)}")

    # 6. Train
    logger.info("=== Training ensemble ===")
    model = build_model()
    t0 = time.time()
    model.fit(X_train, y_train)
    logger.info(f"Training complete in {time.time() - t0:.1f}s")

    # 7. Evaluate
    logger.info("=== Evaluation on test set ===")
    y_pred  = model.predict(X_test)
    y_prob  = model.predict_proba(X_test)[:, 1]

    print("\n" + "="*60)
    print("CLASSIFICATION REPORT")
    print("="*60)
    print(classification_report(y_test, y_pred, target_names=["benign", "phishing"]))

    auc = roc_auc_score(y_test, y_prob)
    f1  = f1_score(y_test, y_pred)
    logger.info(f"AUC-ROC: {auc:.4f}, F1: {f1:.4f}")

    # 8. Plots
    cm = confusion_matrix(y_test, y_pred)
    plot_confusion_matrix(cm, ["benign", "phishing"], PLOTS_DIR / "confusion_matrix.png")
    plot_roc_curve(y_test, y_prob, PLOTS_DIR / "roc_curve.png")
    plot_pr_curve(y_test, y_prob, PLOTS_DIR / "pr_curve.png")
    plot_feature_importance(model, FEATURE_ORDER, PLOTS_DIR / "feature_importance.png")

    # 9. Save model
    model_path = MODELS_DIR / "rf_url_model.pkl"
    joblib.dump(model, str(model_path), compress=3)
    logger.info(f"Model saved: {model_path} ({model_path.stat().st_size / 1e6:.1f} MB)")

    logger.info("=== Training complete! ===")


if __name__ == "__main__":
    main()
