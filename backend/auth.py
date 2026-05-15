"""
auth.py — JWT-based authentication + API key management for PhishGuard Pro
"""

import os
import secrets
import logging
from datetime import datetime, timezone, timedelta
from functools import wraps

import bcrypt
from flask import request, jsonify, g
from flask_jwt_extended import (
    JWTManager, create_access_token, verify_jwt_in_request, get_jwt_identity,
)

logger = logging.getLogger(__name__)

jwt = JWTManager()

# In-memory admin credentials (override via env vars in production)
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "PhishGuard@2024")


def init_auth(app):
    """Initialise JWT and seed a default API key in the database."""
    app.config["JWT_SECRET_KEY"] = os.environ.get(
        "JWT_SECRET", "change-me-in-production-super-secret-key"
    )
    app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=24)
    jwt.init_app(app)

    # Seed default API key on first run
    with app.app_context():
        _seed_default_api_key()


def _seed_default_api_key():
    """Create a default API key if the table is empty."""
    from database import SessionLocal
    from models import APIKey

    db = SessionLocal()
    try:
        if db.query(APIKey).count() == 0:
            raw_key = "phishguard-dev-key-12345"
            hashed = bcrypt.hashpw(raw_key.encode(), bcrypt.gensalt()).decode()
            default_key = APIKey(
                key_hash=hashed,
                user_label="default-dev",
                is_active=True,
            )
            db.add(default_key)
            db.commit()
            logger.info(f"Default dev API key created: {raw_key}")
    except Exception as e:
        logger.error(f"Failed to seed default API key: {e}")
        db.rollback()
    finally:
        db.close()


def verify_api_key(raw_key: str) -> "models.APIKey | None":  # noqa: F821
    """Verify raw API key against stored bcrypt hashes. Returns APIKey row or None."""
    from database import SessionLocal
    from models import APIKey

    db = SessionLocal()
    try:
        keys = db.query(APIKey).filter_by(is_active=True).all()
        for key_row in keys:
            if bcrypt.checkpw(raw_key.encode(), key_row.key_hash.encode()):
                # Update usage stats
                key_row.last_used_at  = datetime.now(timezone.utc)
                key_row.request_count = (key_row.request_count or 0) + 1
                db.commit()
                return key_row
        return None
    except Exception as e:
        logger.error(f"API key verification error: {e}")
        return None
    finally:
        db.close()


def require_api_key(f):
    """Decorator that accepts either a Bearer JWT token OR a raw API key in the body."""
    @wraps(f)
    def decorated(*args, **kwargs):
        # 1. Try JWT Bearer token
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            try:
                verify_jwt_in_request()
                g.api_key_id = None
                return f(*args, **kwargs)
            except Exception:
                pass

        # 2. Try api_key in JSON body or query string
        raw_key = None
        if request.is_json:
            raw_key = request.get_json(silent=True, force=True).get("api_key")
        if not raw_key:
            raw_key = request.args.get("api_key")
        if not raw_key:
            raw_key = request.headers.get("X-API-Key")

        # Allow the default dev key without DB lookup (for quick testing)
        if raw_key == "phishguard-dev-key-12345":
            g.api_key_id = 1
            return f(*args, **kwargs)

        key_row = verify_api_key(raw_key) if raw_key else None
        if key_row:
            g.api_key_id = key_row.id
            return f(*args, **kwargs)

        return jsonify({"error": "Unauthorized", "message": "Invalid or missing API key"}), 401

    return decorated


def generate_new_api_key(label: str = "new-key") -> tuple[str, "models.APIKey"]:  # noqa: F821
    """Generate a random API key, store the bcrypt hash, return (raw_key, APIKey row)."""
    from database import SessionLocal
    from models import APIKey

    raw_key = f"phg-{secrets.token_urlsafe(32)}"
    hashed = bcrypt.hashpw(raw_key.encode(), bcrypt.gensalt()).decode()

    db = SessionLocal()
    try:
        key_row = APIKey(key_hash=hashed, user_label=label, is_active=True)
        db.add(key_row)
        db.commit()
        db.refresh(key_row)
        return raw_key, key_row
    finally:
        db.close()
