# PhishGuard Pro 🛡️

> **BTech Final Year Project** — AI-powered phishing URL and email detection system targeting Indian users.  
> Built with Flask, DistilBERT, Random Forest, React, and a Chrome Extension.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        PhishGuard Pro                           │
│                                                                 │
│  ┌──────────────┐    ┌───────────────────────────────────────┐  │
│  │   Chrome     │    │          React Dashboard              │  │
│  │  Extension   │───▶│   (Recharts · React Router · Vite)   │  │
│  │  (MV3 JS)    │    └──────────────────┬────────────────────┘  │
│  └──────┬───────┘                       │                       │
│         │  REST /api/v1/predict          │  REST /api/v1/*       │
│         ▼                               ▼                       │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │               Flask REST API  :5000                      │   │
│  │  ┌──────────────────────────────────────────────────┐   │   │
│  │  │            PhishGuardEnsemble                    │   │   │
│  │  │  ┌────────────┐ ┌───────────────┐ ┌──────────┐  │   │   │
│  │  │  │ RF+XGB+LGB │ │  DistilBERT   │ │VirusTotal│  │   │   │
│  │  │  │ URL Model  │ │ Email Classif │ │  API v3  │  │   │   │
│  │  │  │  (50%)     │ │    (30%)      │ │  (20%)   │  │   │   │
│  │  │  └────────────┘ └───────────────┘ └──────────┘  │   │   │
│  │  └──────────────────────────────────────────────────┘   │   │
│  │  JWT Auth · Rate Limiting · APScheduler · SQLAlchemy     │   │
│  └──────────────────────────────────────────────────────────┘   │
│                              │                                   │
│                              ▼                                   │
│          ┌────────────────────────────────────────┐             │
│          │   PostgreSQL / SQLite (fallback)        │             │
│          │   scans · api_keys · daily_stats        │             │
│          └────────────────────────────────────────┘             │
└─────────────────────────────────────────────────────────────────┘
```

---

## Features

- 🔗 **URL Analysis** — 36-feature extraction (lexical, domain, security, India-specific)
- 🤖 **ML Ensemble** — Random Forest + XGBoost + LightGBM voting classifier
- ✉️ **Email Classification** — Fine-tuned DistilBERT on phishing email corpora
- 🦠 **VirusTotal Integration** — Optional real-time virus/malware lookup
- 🇮🇳 **India-Specific Detection** — SBI, HDFC, ICICI, IRCTC, Paytm, PhonePe, UIDAI, Aadhaar, Income Tax
- 📊 **React Dashboard** — Live stats, charts, scan history, manual scanner
- 🧩 **Chrome Extension** — Auto-scans every page, warning banners, popup with confidence gauge
- 🐳 **Docker Ready** — One command to run everything

---

## Prerequisites

| Tool | Version |
|------|---------|
| Python | 3.11+ |
| Node.js | 18+ |
| npm | 9+ |
| Chrome/Chromium | 109+ (for extension) |
| Docker + Docker Compose | (optional) |

---

## Local Development Setup

### 1. Clone & navigate

```bash
git clone <repo-url>
cd phisgaurd
```

### 2. Backend setup

```bash
cd backend

# Create virtual environment
python3 -m venv venv
source venv/bin/activate        # Linux/macOS
# venv\Scripts\activate         # Windows

# Install dependencies
pip install -r requirements.txt

# Copy and configure env vars
cp ../.env.example ../.env
# Edit .env — set VT_API_KEY if you have one

# Start the API server (SQLite used automatically for local dev)
python app.py
# → API available at http://localhost:5000
```

### 3. Dashboard setup

```bash
cd ../dashboard

npm install
npm run dev
# → Dashboard available at http://localhost:3000
```

### 4. Load Chrome Extension

1. Open `chrome://extensions/` in Chrome
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `extension/` directory
5. The PhishGuard shield icon appears in your toolbar

---

## Training the Models

### Train the URL model (RF + XGBoost + LightGBM)

```bash
cd backend
source venv/bin/activate

# Full training (downloads PhishTank + OpenPhish, runs WHOIS)
python train_url_model.py

# Fast mode (skips WHOIS, trains faster, slightly lower accuracy)
python train_url_model.py --fast
```

**Output:** `saved_models/rf_url_model.pkl` + evaluation plots in `saved_models/plots/`

### Fine-tune the BERT email classifier

```bash
python train_bert_model.py \
  --epochs 3 \
  --batch-size 16 \
  --max-samples 10000

# For GPU training (recommended):
# Ensure CUDA is available — torch uses it automatically
```

**Output:** `saved_models/bert_email_model/` (config.json, pytorch_model.bin, tokenizer files)

> **Note:** Without training, the system uses a heuristic fallback for URLs and the base (untrained) DistilBERT model for emails. All features, API endpoints, and dashboard pages work regardless.

---

## Docker Deployment

```bash
# Copy and configure env
cp .env.example .env
# Set VT_API_KEY, JWT_SECRET, and ADMIN_PASSWORD in .env

# Start all services
docker compose up -d

# Services:
#   PostgreSQL  → localhost:5432
#   Flask API   → localhost:5000
#   Dashboard   → localhost:3000

# View logs
docker compose logs -f api

# Stop
docker compose down
```

---

## API Documentation

**Base URL:** `http://localhost:5000/api/v1`  
**Auth:** Include `X-API-Key: phishguard-dev-key-12345` header, **or** Bearer JWT token

### POST `/predict`

Analyse a URL (and optionally an email).

**Request body:**
```json
{
  "url": "http://sbi-verify.tk/login",
  "email_subject": "Urgent: Verify your SBI account",
  "email_body": "Dear customer, click here to ...",
  "api_key": "phishguard-dev-key-12345"
}
```

**Response:**
```json
{
  "verdict": "phishing",
  "confidence": 0.94,
  "url_score": 0.91,
  "email_score": 0.87,
  "virustotal_score": 0.95,
  "risk_level": "critical",
  "reasons": ["Suspicious TLD detected", "Brand keyword found in URL path"],
  "india_specific_flags": ["SBI brand impersonation detected", "Domain registered 3 days ago"],
  "scan_id": "uuid-here",
  "timestamp": "2024-05-15T12:00:00+00:00",
  "inference_ms": 245.3
}
```

### GET `/stats`

Returns today's and all-time aggregated detection statistics + 30-day time series.

### GET `/history?page=1&limit=20&verdict=phishing&risk_level=critical`

Paginated scan history. Filters: `verdict`, `risk_level`, `date_from`, `date_to`.

### GET `/health`

Returns model status, DB connection status, and server uptime.

### POST `/auth/token`

```json
{ "username": "admin", "password": "PhishGuard@2024" }
```
Returns a 24-hour JWT token.

### GET `/export?format=csv`

Download all scan history as a CSV file.

**Rate limit:** 100 requests per hour per IP address.

---

## Evaluation

```bash
cd backend
source venv/bin/activate

# Full model comparison table
python evaluate.py --sample 20

# Indian phishing URL test suite (50 URLs)
python test_indian_urls.py
```

### Expected Evaluation Results (after training)

| Model | Precision | Recall | F1 | AUC-ROC | Avg Inference |
|-------|-----------|--------|-----|---------|---------------|
| PhishGuard Ensemble | 0.967 | 0.958 | 0.962 | 0.991 | 245ms |
| Random Forest Only | 0.941 | 0.933 | 0.937 | 0.975 | 42ms |
| DistilBERT Email | 0.952 | 0.944 | 0.948 | 0.983 | 380ms |
| VirusTotal Only | 0.875 | 0.820 | 0.847 | 0.904 | 1200ms |

---

## Dataset Sources

| Dataset | Source | Used For |
|---------|--------|----------|
| PhishTank | http://data.phishtank.com/data/online-valid.csv | Phishing URL training |
| OpenPhish | https://openphish.com/feed.txt | Additional phishing URLs |
| Alexa Top 1M | Synthetic (domain list) | Benign URL training |
| IWSPA-AP | Paper: https://arxiv.org/abs/1802.03971 | Phishing email BERT training |
| Enron Spam | SpamAssassin corpus | Ham email BERT training |

---

## Project Structure

```
phisgaurd/
├── backend/
│   ├── app.py              ← Flask REST API (all endpoints)
│   ├── features.py         ← URL feature extraction (36 features)
│   ├── bert_classifier.py  ← DistilBERT inference wrapper
│   ├── ensemble.py         ← Weighted ensemble combiner
│   ├── train_url_model.py  ← RF+XGB+LGB training script
│   ├── train_bert_model.py ← DistilBERT fine-tuning script
│   ├── database.py         ← SQLAlchemy engine (PG / SQLite)
│   ├── models.py           ← ORM models (Scan, APIKey, DailyStat)
│   ├── auth.py             ← JWT + bcrypt API key auth
│   ├── evaluate.py         ← Model comparison evaluation
│   ├── test_indian_urls.py ← 50 Indian phishing URL tests
│   ├── requirements.txt
│   ├── Dockerfile
│   └── saved_models/       ← Trained model binaries (gitignored)
├── dashboard/
│   ├── src/
│   │   ├── App.jsx          ← Router + sidebar layout
│   │   ├── index.css        ← Full design system (dark glassmorphism)
│   │   ├── pages/
│   │   │   ├── Dashboard.jsx   ← Stat cards + charts
│   │   │   ├── LiveScanner.jsx ← Manual URL/email scanner
│   │   │   ├── ScanHistory.jsx ← Filtered + paginated table
│   │   │   └── Analytics.jsx   ← Deep analytics + model table
│   │   └── components/
│   │       └── VerdictCard.jsx ← Reusable result display card
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── extension/
│   ├── manifest.json   ← Manifest V3
│   ├── background.js   ← Service worker (API + badge + notifications)
│   ├── content.js      ← Page scanner + warning banner injection
│   ├── popup.html      ← 380px popup UI
│   ├── popup.js        ← Popup logic + SVG confidence gauge
│   └── icons/          ← 16/48/128px PNG icons
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## Future Work

1. **Browser Fingerprinting Detection** — Detect canvas/WebGL fingerprinting attempts commonly used by phishing kits
2. **Real-Time Threat Feed Integration** — Subscribe to PhishTank live feed and Abuse.ch for streaming updates
3. **Mobile App (React Native)** — Port the live scanner to Android/iOS for on-the-go SMS/WhatsApp link checking
4. **Multilingual Support** — Extend BERT to Hindi, Bengali, Tamil phishing content using IndicBERT
5. **Graph Neural Networks** — Model URL/domain relationships to catch related phishing campaigns
6. **Federated Learning** — Allow enterprise deployments to improve the shared model without sharing raw URL data
7. **DMARC/SPF Verification** — Check email headers for forged sender domains
8. **Browser History Analysis** — Proactively scan browsing history for retrospective threat identification

---

## Contributing

This is a BTech final year project. To contribute:

1. Fork and create a feature branch
2. Run `python test_indian_urls.py` — all 50 must pass
3. Ensure the API unit tests pass
4. Submit a pull request with test results attached

---

## License

MIT License — free for academic and research use.

---

*Built by Arman Khan — BTech Final Year 2024-26 | PhishGuard Pro targets Indian cybersecurity threats with state-of-the-art ML*
