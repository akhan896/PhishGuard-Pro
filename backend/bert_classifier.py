"""
bert_classifier.py — DistilBERT-based email phishing classifier for PhishGuard Pro
"""

import os
import logging
from pathlib import Path

import torch
import numpy as np

logger = logging.getLogger(__name__)

MODEL_DIR = Path(__file__).parent / "saved_models" / "bert_email_model"

# Lazy-loaded globals
_tokenizer = None
_model = None
_device = None


def _load_model():
    """Load the fine-tuned DistilBERT model on first call."""
    global _tokenizer, _model, _device

    if _model is not None:
        return  # already loaded

    from transformers import DistilBertTokenizerFast, DistilBertForSequenceClassification

    _device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    if MODEL_DIR.exists() and (MODEL_DIR / "config.json").exists():
        logger.info(f"Loading BERT email model from {MODEL_DIR}")
        _tokenizer = DistilBertTokenizerFast.from_pretrained(str(MODEL_DIR))
        _model = DistilBertForSequenceClassification.from_pretrained(str(MODEL_DIR))
    else:
        # Fall back to base pre-trained model (untrained — scores will be ~0.5)
        logger.warning(
            "Fine-tuned BERT model not found. Using base distilbert-base-uncased. "
            "Run train_bert_model.py to fine-tune."
        )
        _tokenizer = DistilBertTokenizerFast.from_pretrained("distilbert-base-uncased")
        _model = DistilBertForSequenceClassification.from_pretrained(
            "distilbert-base-uncased", num_labels=2
        )

    _model.to(_device)
    _model.eval()
    logger.info(f"BERT email classifier ready on {_device}")


def predict_email(subject: str, body: str) -> float:
    """
    Run inference on an email subject + body.

    Returns a phishing probability score between 0.0 and 1.0.
    The input is formatted as:  <subject> [SEP] <body>  (truncated to 512 tokens).
    """
    _load_model()

    combined = f"{subject} [SEP] {body}"

    inputs = _tokenizer(
        combined,
        return_tensors="pt",
        truncation=True,
        max_length=512,
        padding=True,
    )
    inputs = {k: v.to(_device) for k, v in inputs.items()}

    with torch.no_grad():
        logits = _model(**inputs).logits  # shape [1, 2]

    probs = torch.softmax(logits, dim=-1)
    # Index 1 = phishing class (convention used in training)
    phishing_prob = probs[0][1].item()
    return float(np.clip(phishing_prob, 0.0, 1.0))


def batch_predict_emails(samples: list[tuple[str, str]]) -> list[float]:
    """
    Batch prediction for a list of (subject, body) tuples.
    Returns list of phishing probability scores.
    """
    _load_model()

    texts = [f"{s} [SEP] {b}" for s, b in samples]
    inputs = _tokenizer(
        texts,
        return_tensors="pt",
        truncation=True,
        max_length=512,
        padding=True,
    )
    inputs = {k: v.to(_device) for k, v in inputs.items()}

    with torch.no_grad():
        logits = _model(**inputs).logits

    probs = torch.softmax(logits, dim=-1)[:, 1].cpu().numpy()
    return [float(np.clip(p, 0.0, 1.0)) for p in probs]
