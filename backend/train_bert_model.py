"""
train_bert_model.py — Fine-tune DistilBERT for email phishing classification.

Dataset sources:
  - IWSPA-AP (International Workshop on Security and Privacy Analytics)
    Download from: https://arxiv.org/abs/1802.03971  (use synthetic fallback if unavailable)
  - Enron spam dataset  (downloaded from SpamAssassin public corpus)

Output: saved_models/bert_email_model/

Usage:
  python train_bert_model.py [--epochs 3] [--batch-size 16] [--max-samples 10000]
"""

import argparse
import logging
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import (
    DistilBertTokenizerFast,
    DistilBertForSequenceClassification,
    get_linear_schedule_with_warmup,
)
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

BASE_DIR   = Path(__file__).parent
MODELS_DIR = BASE_DIR / "saved_models"
OUTPUT_DIR = MODELS_DIR / "bert_email_model"
MODELS_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)


# ── Dataset ────────────────────────────────────────────────────────────────────

class EmailDataset(Dataset):
    def __init__(self, texts: list[str], labels: list[int], tokenizer, max_len=512):
        self.labels    = labels
        self.encodings = tokenizer(
            texts,
            truncation=True,
            padding=True,
            max_length=max_len,
            return_tensors="pt",
        )

    def __len__(self):
        return len(self.labels)

    def __getitem__(self, idx):
        item = {k: v[idx] for k, v in self.encodings.items()}
        item["labels"] = torch.tensor(self.labels[idx], dtype=torch.long)
        return item


# ── Data loaders ───────────────────────────────────────────────────────────────

def _generate_synthetic_data(n_phish: int = 4000, n_ham: int = 4000) -> tuple[list, list]:
    """
    Generate synthetic phishing and ham email texts for training
    when real datasets are unavailable.
    """
    rng = np.random.default_rng(42)

    phishing_subjects = [
        "Urgent: Verify your SBI account now", "Your HDFC account has been suspended",
        "Action required: KYC update for PhonePe", "IRCTC ticket refund — click to claim",
        "Aadhaar verification pending — act now", "Your Income Tax refund is ready",
        "Paytm wallet blocked — verify immediately", "ICICI Bank: Unusual activity detected",
        "Update your UPI PIN to avoid deactivation", "Win ₹50,000 — claim your prize now",
    ]
    phishing_bodies = [
        "Dear customer, your account will be suspended. Click here to verify: http://sbi-verify.tk/login",
        "We detected suspicious activity. Please confirm your password at http://hdfc-secure.xyz/update",
        "Your KYC is incomplete. Provide OTP at http://phonepe-kyc.ml/verify within 24 hours.",
        "You have a refund of ₹3,450 from IRCTC. Enter card details: http://irctc-refund.pw/claim",
        "Aadhaar link mandatory. Update biometrics: http://uidai-update.top/aadhaar or face suspension",
        "Income tax refund ₹12,850 pending. Login: http://incometax-refund.cf/claim?token=abc123",
        "Paytm wallet blocked. Verify identity at http://paytm-verify.gq/kyc using OTP sent to your number",
        "ICICI: Card blocked. Click http://icici-unblock.tk/verify and enter card number to restore access",
        "UPI PIN expired. Reset immediately at http://bhim-upi.xyz/reset or lose access to your account",
        "Congratulations! You won. Claim prize: http://win-prize.tk. Enter bank details to transfer funds.",
    ]
    ham_subjects = [
        "Meeting rescheduled to 3pm", "Team lunch tomorrow at 1pm",
        "Q1 report attached for review", "Welcome to the newsletter",
        "Your order has shipped", "Invoice #4521 from ABC Ltd",
        "Reminder: project deadline Friday", "Happy Birthday! Wishing you well",
        "Conference registration confirmed", "Monthly account statement",
    ]
    ham_bodies = [
        "Hi team, the weekly sync is moved to 3pm IST. Please update your calendars. Regards, Priya",
        "Everyone is invited to lunch tomorrow at the cafeteria. Menu: North Indian. See you there!",
        "Please find attached the Q1 financial summary. Review and share feedback by EOD Monday. Thanks.",
        "You are now subscribed to our weekly newsletter. Click here to manage preferences anytime.",
        "Your order #ORD12345 has been shipped. Expected delivery: 3-5 business days. Track at our website.",
        "Please find enclosed Invoice #4521 for services rendered in April. Payment due in 15 days.",
        "This is a reminder that the project deadline is this Friday. Please submit all deliverables by 5pm.",
        "Wishing you a very Happy Birthday! Hope this year brings you joy and success. Best wishes!",
        "Your registration for the National Tech Conference 2024 is confirmed. See you in Bangalore!",
        "Your SBI account statement for April 2024 is now available in internet banking. Login to view.",
    ]

    texts, labels = [], []
    for i in range(n_phish):
        subj = phishing_subjects[i % len(phishing_subjects)]
        body = phishing_bodies[i % len(phishing_bodies)]
        # Add slight variations
        variation = f" Reference: REF{rng.integers(10000, 99999)}"
        texts.append(f"{subj} [SEP] {body}{variation}")
        labels.append(1)

    for i in range(n_ham):
        subj = ham_subjects[i % len(ham_subjects)]
        body = ham_bodies[i % len(ham_bodies)]
        variation = f" Note-{rng.integers(1000, 9999)}"
        texts.append(f"{subj} [SEP] {body}{variation}")
        labels.append(0)

    return texts, labels


def load_enron_spam(max_samples: int = 5000) -> tuple[list, list]:
    """Try to load Enron spam dataset from local cache. Falls back to synthetic."""
    enron_path = MODELS_DIR / "data_cache" / "enron_spam.csv"
    if enron_path.exists():
        logger.info(f"Loading Enron spam from {enron_path}")
        df = pd.read_csv(enron_path).dropna()
        if "text" in df.columns and "label" in df.columns:
            texts  = df["text"].astype(str).tolist()[:max_samples]
            labels = df["label"].astype(int).tolist()[:max_samples]
            return texts, labels

    logger.info("Enron dataset not found locally. Using synthetic data.")
    return [], []


# ── Training ───────────────────────────────────────────────────────────────────

def train_model(
    epochs: int      = 3,
    batch_size: int  = 16,
    lr: float        = 2e-5,
    max_samples: int = 10000,
    max_len: int     = 512,
):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    logger.info(f"Training on: {device}")

    # 1. Load data
    texts, labels = _generate_synthetic_data(
        n_phish=max_samples // 2, n_ham=max_samples // 2
    )
    enron_texts, enron_labels = load_enron_spam(max_samples // 2)
    if enron_texts:
        texts  += enron_texts
        labels += enron_labels
        logger.info(f"Added {len(enron_texts)} Enron samples")

    logger.info(f"Total samples: {len(texts)} (phishing={sum(labels)}, ham={len(labels)-sum(labels)})")

    # 2. Split
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.15, stratify=labels, random_state=42
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train, y_train, test_size=0.1, stratify=y_train, random_state=42
    )

    # 3. Tokenise
    logger.info("Tokenising …")
    tokenizer = DistilBertTokenizerFast.from_pretrained("distilbert-base-uncased")
    train_ds = EmailDataset(X_train, y_train, tokenizer, max_len)
    val_ds   = EmailDataset(X_val,   y_val,   tokenizer, max_len)
    test_ds  = EmailDataset(X_test,  y_test,  tokenizer, max_len)

    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True)
    val_loader   = DataLoader(val_ds,   batch_size=batch_size)
    test_loader  = DataLoader(test_ds,  batch_size=batch_size)

    # 4. Model
    logger.info("Loading DistilBERT model …")
    model = DistilBertForSequenceClassification.from_pretrained(
        "distilbert-base-uncased",
        num_labels=2,
        hidden_dropout_prob=0.3,
        attention_probs_dropout_prob=0.3,
    )
    model.to(device)

    # 5. Optimiser + scheduler
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    total_steps = len(train_loader) * epochs
    scheduler = get_linear_schedule_with_warmup(
        optimizer,
        num_warmup_steps=int(0.1 * total_steps),
        num_training_steps=total_steps,
    )

    # 6. Training loop
    best_val_f1 = 0.0
    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for batch_idx, batch in enumerate(train_loader):
            batch = {k: v.to(device) for k, v in batch.items()}
            outputs = model(**batch)
            loss    = outputs.loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            optimizer.zero_grad()
            total_loss += loss.item()

            if batch_idx % 50 == 0:
                logger.info(f"  Epoch {epoch}/{epochs}  Batch {batch_idx}/{len(train_loader)}  Loss: {loss.item():.4f}")

        avg_loss = total_loss / len(train_loader)
        logger.info(f"Epoch {epoch} avg train loss: {avg_loss:.4f}")

        # Validation
        model.eval()
        val_preds, val_labels_list = [], []
        with torch.no_grad():
            for batch in val_loader:
                batch   = {k: v.to(device) for k, v in batch.items()}
                outputs = model(**batch)
                preds   = torch.argmax(outputs.logits, dim=1)
                val_preds.extend(preds.cpu().numpy())
                val_labels_list.extend(batch["labels"].cpu().numpy())

        from sklearn.metrics import f1_score
        val_f1 = f1_score(val_labels_list, val_preds)
        logger.info(f"Epoch {epoch} validation F1: {val_f1:.4f}")

        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            model.save_pretrained(str(OUTPUT_DIR))
            tokenizer.save_pretrained(str(OUTPUT_DIR))
            logger.info(f"  → Best model saved (val F1={best_val_f1:.4f})")

    # 7. Test evaluation
    logger.info("=== Test Set Evaluation ===")
    # Load best model
    best_model = DistilBertForSequenceClassification.from_pretrained(str(OUTPUT_DIR))
    best_model.to(device)
    best_model.eval()

    test_preds, test_probs, test_labels_list = [], [], []
    with torch.no_grad():
        for batch in test_loader:
            batch    = {k: v.to(device) for k, v in batch.items()}
            outputs  = best_model(**batch)
            probs    = torch.softmax(outputs.logits, dim=1)[:, 1]
            preds    = torch.argmax(outputs.logits, dim=1)
            test_preds.extend(preds.cpu().numpy())
            test_probs.extend(probs.cpu().numpy())
            test_labels_list.extend(batch["labels"].cpu().numpy())

    print("\n" + "="*60)
    print("BERT EMAIL CLASSIFIER — TEST SET REPORT")
    print("="*60)
    print(classification_report(test_labels_list, test_preds, target_names=["ham", "phishing"]))
    auc = roc_auc_score(test_labels_list, test_probs)
    logger.info(f"Test AUC-ROC: {auc:.4f}")
    logger.info(f"Model saved to: {OUTPUT_DIR}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train DistilBERT email phishing classifier")
    parser.add_argument("--epochs",      type=int,   default=3,     help="Training epochs")
    parser.add_argument("--batch-size",  type=int,   default=16,    help="Batch size")
    parser.add_argument("--lr",          type=float, default=2e-5,  help="Learning rate")
    parser.add_argument("--max-samples", type=int,   default=10000, help="Max training samples")
    parser.add_argument("--max-len",     type=int,   default=512,   help="Max token length")
    args = parser.parse_args()

    train_model(
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        max_samples=args.max_samples,
        max_len=args.max_len,
    )
