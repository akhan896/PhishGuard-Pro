"""
app.py — PhishGuard Pro Flask REST API
"""

import os
import csv
import io
import logging
from datetime import date, datetime, timezone, timedelta

from flask import Flask, request, jsonify, Response, g
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_jwt_extended import create_access_token
from apscheduler.schedulers.background import BackgroundScheduler

from database import init_db, SessionLocal
from models import Scan, APIKey, DailyStat
from auth import init_auth, require_api_key, ADMIN_USERNAME, ADMIN_PASSWORD
from ensemble import get_ensemble

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# ── App factory ────────────────────────────────────────────────────────────────
app = Flask(__name__)

# CORS — allow React dashboard and Chrome extension
CORS(
    app,
    origins=[
        "http://localhost:3000",
        "http://localhost:5173",
        "chrome-extension://*",
    ],
    supports_credentials=True,
)

# Rate limiting
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "100 per hour"],
    storage_uri="memory://",
)

# Auth & DB — init_db MUST run before init_auth so tables exist before seeding
with app.app_context():
    init_db()
init_auth(app)

_start_time = datetime.now(timezone.utc)


# ── Scheduler: nightly stats aggregation ──────────────────────────────────────

def _aggregate_daily_stats():
    """Aggregate yesterday's scan data into daily_stats table."""
    yesterday = date.today() - timedelta(days=1)
    db = SessionLocal()
    try:
        from sqlalchemy import func, cast, Date as SQLDate
        rows = (
            db.query(Scan)
            .filter(cast(Scan.created_at, SQLDate) == yesterday)
            .all()
        )
        if not rows:
            return

        phishing  = sum(1 for r in rows if r.verdict == "phishing")
        suspicious = sum(1 for r in rows if r.verdict == "suspicious")
        safe      = sum(1 for r in rows if r.verdict == "safe")

        from urllib.parse import urlparse
        from collections import Counter
        domains = Counter()
        for r in rows:
            try:
                d = urlparse(r.url).hostname or r.url
                domains[d] += 1
            except Exception:
                pass
        top_domains = [{"domain": d, "count": c} for d, c in domains.most_common(10)]

        existing = db.query(DailyStat).filter_by(date=yesterday).first()
        if existing:
            existing.total_scans      = len(rows)
            existing.phishing_count   = phishing
            existing.suspicious_count = suspicious
            existing.safe_count       = safe
            existing.top_domains      = top_domains
        else:
            stat = DailyStat(
                date=yesterday,
                total_scans=len(rows),
                phishing_count=phishing,
                suspicious_count=suspicious,
                safe_count=safe,
                top_domains=top_domains,
            )
            db.add(stat)
        db.commit()
        logger.info(f"Daily stats aggregated for {yesterday}: {len(rows)} scans")
    except Exception as e:
        logger.error(f"Stats aggregation failed: {e}")
        db.rollback()
    finally:
        db.close()


scheduler = BackgroundScheduler()
scheduler.add_job(_aggregate_daily_stats, "cron", hour=0, minute=5)
scheduler.start()


# ── Request logging middleware ─────────────────────────────────────────────────

@app.before_request
def _log_request():
    g.request_start = datetime.now(timezone.utc)


@app.after_request
def _add_headers(response):
    response.headers["X-PhishGuard-Version"] = "1.0.0"
    return response


# ── Helper ────────────────────────────────────────────────────────────────────

def _save_scan(result: dict, url: str, email_subject: str | None, user_ip: str, api_key_id: int | None):
    db = SessionLocal()
    try:
        scan = Scan(
            id            = result["scan_id"],
            url           = url,
            email_subject = email_subject,
            verdict       = result["verdict"],
            confidence    = result["confidence"],
            url_score     = result["url_score"],
            email_score   = result["email_score"],
            vt_score      = result["virustotal_score"],
            risk_level    = result["risk_level"],
            reasons       = result.get("reasons", []),
            india_flags   = result.get("india_specific_flags", []),
            user_ip       = user_ip,
            api_key_id    = api_key_id,
        )
        db.add(scan)
        db.commit()
    except Exception as e:
        logger.error(f"Failed to save scan: {e}")
        db.rollback()
    finally:
        db.close()


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.route("/api/v1/health", methods=["GET"])
def health():
    """Health check endpoint."""
    import joblib
    from pathlib import Path

    model_path = Path(__file__).parent / "saved_models" / "rf_url_model.pkl"
    bert_path  = Path(__file__).parent / "saved_models" / "bert_email_model" / "config.json"

    db_ok = True
    try:
        db = SessionLocal()
        db.execute(__import__("sqlalchemy").text("SELECT 1"))
        db.close()
    except Exception:
        db_ok = False

    uptime_s = (datetime.now(timezone.utc) - _start_time).total_seconds()

    return jsonify({
        "status": "healthy",
        "models": {
            "url_model":    model_path.exists(),
            "bert_model":   bert_path.exists(),
        },
        "database": db_ok,
        "uptime_seconds": int(uptime_s),
        "version": "1.0.0",
    })


@app.route("/api/v1/auth/token", methods=["POST"])
@limiter.limit("20 per hour")
def get_token():
    """Exchange username+password for JWT access token."""
    data = request.get_json(silent=True, force=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        token = create_access_token(identity=username)
        return jsonify({"access_token": token, "token_type": "bearer", "expires_in": 86400})

    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/api/v1/predict", methods=["POST"])
@limiter.limit("100 per hour")
@require_api_key
def predict():
    """Main prediction endpoint."""
    data = request.get_json(silent=True, force=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "url field is required"}), 400

    email_subject = data.get("email_subject") or ""
    email_body    = data.get("email_body") or ""

    try:
        ensemble = get_ensemble()
        result = ensemble.predict(
            url=url,
            email_subject=email_subject or None,
            email_body=email_body or None,
        )
    except Exception as e:
        logger.exception(f"Prediction error: {e}")
        return jsonify({"error": "Prediction failed", "detail": str(e)}), 500

    # Persist to DB asynchronously (best-effort)
    try:
        _save_scan(
            result=result,
            url=url,
            email_subject=email_subject or None,
            user_ip=request.remote_addr,
            api_key_id=getattr(g, "api_key_id", None),
        )
    except Exception as e:
        logger.warning(f"Scan persistence error: {e}")

    return jsonify(result), 200


@app.route("/api/v1/stats", methods=["GET"])
@require_api_key
def stats():
    """Aggregate statistics endpoint."""
    db = SessionLocal()
    try:
        from sqlalchemy import func, cast, Date as SQLDate

        today = date.today()

        scans_today  = db.query(Scan).filter(cast(Scan.created_at, SQLDate) == today).count()
        phish_today  = db.query(Scan).filter(
            cast(Scan.created_at, SQLDate) == today,
            Scan.verdict == "phishing",
        ).count()

        # Last 30 days time series from daily_stats
        thirty_days_ago = today - timedelta(days=30)
        daily = (
            db.query(DailyStat)
            .filter(DailyStat.date >= thirty_days_ago)
            .order_by(DailyStat.date)
            .all()
        )
        time_series = [d.to_dict() for d in daily]

        # Top phishing domains (all time)
        from collections import Counter
        from urllib.parse import urlparse
        phish_scans = db.query(Scan.url).filter(Scan.verdict == "phishing").limit(5000).all()
        domain_counter = Counter()
        for (url,) in phish_scans:
            try:
                domain_counter[urlparse(url).hostname or url] += 1
            except Exception:
                pass
        top_domains = [{"domain": d, "count": c} for d, c in domain_counter.most_common(10)]

        total_scans_all = db.query(Scan).count()
        total_phish_all = db.query(Scan).filter(Scan.verdict == "phishing").count()
        detection_rate  = round(total_phish_all / max(total_scans_all, 1) * 100, 2)

        return jsonify({
            "today": {
                "total_scans":     scans_today,
                "phishing_detected": phish_today,
            },
            "all_time": {
                "total_scans":     total_scans_all,
                "phishing_count":  total_phish_all,
                "detection_rate":  detection_rate,
            },
            "top_phishing_domains": top_domains,
            "time_series_30d":      time_series,
        })
    finally:
        db.close()


@app.route("/api/v1/history", methods=["GET"])
@require_api_key
def history():
    """Paginated scan history with filtering."""
    page    = max(int(request.args.get("page", 1)), 1)
    limit   = min(int(request.args.get("limit", 20)), 100)
    verdict = request.args.get("verdict")
    risk    = request.args.get("risk_level")
    date_from = request.args.get("date_from")
    date_to   = request.args.get("date_to")

    db = SessionLocal()
    try:
        q = db.query(Scan)
        if verdict:
            q = q.filter(Scan.verdict == verdict)
        if risk:
            q = q.filter(Scan.risk_level == risk)
        if date_from:
            q = q.filter(Scan.created_at >= datetime.fromisoformat(date_from))
        if date_to:
            q = q.filter(Scan.created_at <= datetime.fromisoformat(date_to))

        total = q.count()
        scans = q.order_by(Scan.created_at.desc()).offset((page - 1) * limit).limit(limit).all()

        return jsonify({
            "page":       page,
            "limit":      limit,
            "total":      total,
            "total_pages": (total + limit - 1) // limit,
            "scans":      [s.to_dict() for s in scans],
        })
    finally:
        db.close()


@app.route("/api/v1/export", methods=["GET"])
@require_api_key
def export_csv():
    """Export scan history as CSV."""
    fmt = request.args.get("format", "csv")
    if fmt != "csv":
        return jsonify({"error": "Only format=csv is supported"}), 400

    db = SessionLocal()
    try:
        scans = db.query(Scan).order_by(Scan.created_at.desc()).limit(10000).all()
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=[
                "id", "url", "verdict", "confidence", "url_score",
                "email_score", "vt_score", "risk_level", "user_ip", "created_at",
            ],
        )
        writer.writeheader()
        for s in scans:
            writer.writerow({
                "id":          s.id,
                "url":         s.url,
                "verdict":     s.verdict,
                "confidence":  s.confidence,
                "url_score":   s.url_score,
                "email_score": s.email_score,
                "vt_score":    s.vt_score,
                "risk_level":  s.risk_level,
                "user_ip":     s.user_ip,
                "created_at":  s.created_at.isoformat() if s.created_at else "",
            })
        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=phishguard_export.csv"},
        )
    finally:
        db.close()


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
