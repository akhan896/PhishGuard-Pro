"""
models.py — SQLAlchemy ORM models for PhishGuard Pro
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, Date, Float, ForeignKey,
    Integer, String, Text, DateTime,
)
from sqlalchemy.orm import relationship

try:
    from sqlalchemy.dialects.postgresql import JSON, UUID
    _pg = True
except ImportError:
    _pg = False

from sqlalchemy import JSON as _JSON  # works on both backends

from database import Base


def _now():
    return datetime.now(timezone.utc)


def _uuid():
    return str(uuid.uuid4())


# ── api_keys ──────────────────────────────────────────────────────────────────

class APIKey(Base):
    __tablename__ = "api_keys"

    id             = Column(Integer, primary_key=True, autoincrement=True)
    key_hash       = Column(String(128), nullable=False, unique=True, index=True)
    user_label     = Column(String(100), nullable=False, default="default")
    created_at     = Column(DateTime(timezone=True), default=_now, nullable=False)
    last_used_at   = Column(DateTime(timezone=True), nullable=True)
    request_count  = Column(Integer, default=0, nullable=False)
    is_active      = Column(Boolean, default=True, nullable=False)

    scans = relationship("Scan", back_populates="api_key_rel", lazy="dynamic")

    def __repr__(self):
        return f"<APIKey id={self.id} label={self.user_label}>"


# ── scans ─────────────────────────────────────────────────────────────────────

class Scan(Base):
    __tablename__ = "scans"

    id            = Column(String(36), primary_key=True, default=_uuid)
    url           = Column(Text, nullable=False)
    email_subject = Column(Text, nullable=True)
    verdict       = Column(String(20), nullable=False)
    confidence    = Column(Float, nullable=False)
    url_score     = Column(Float, nullable=False)
    email_score   = Column(Float, nullable=False)
    vt_score      = Column(Float, nullable=False)
    risk_level    = Column(String(20), nullable=False)
    reasons       = Column(_JSON, nullable=True)
    india_flags   = Column(_JSON, nullable=True)
    user_ip       = Column(String(45), nullable=True)
    api_key_id    = Column(Integer, ForeignKey("api_keys.id"), nullable=True)
    created_at    = Column(DateTime(timezone=True), default=_now, nullable=False, index=True)

    api_key_rel   = relationship("APIKey", back_populates="scans")

    def to_dict(self):
        return {
            "id":            self.id,
            "url":           self.url,
            "email_subject": self.email_subject,
            "verdict":       self.verdict,
            "confidence":    self.confidence,
            "url_score":     self.url_score,
            "email_score":   self.email_score,
            "vt_score":      self.vt_score,
            "risk_level":    self.risk_level,
            "reasons":       self.reasons or [],
            "india_flags":   self.india_flags or [],
            "user_ip":       self.user_ip,
            "created_at":    self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self):
        return f"<Scan id={self.id} verdict={self.verdict}>"


# ── daily_stats ───────────────────────────────────────────────────────────────

class DailyStat(Base):
    __tablename__ = "daily_stats"

    date             = Column(Date, primary_key=True)
    total_scans      = Column(Integer, default=0)
    phishing_count   = Column(Integer, default=0)
    suspicious_count = Column(Integer, default=0)
    safe_count       = Column(Integer, default=0)
    top_domains      = Column(_JSON, nullable=True)  # list of {domain, count}

    def to_dict(self):
        return {
            "date":             self.date.isoformat() if self.date else None,
            "total_scans":      self.total_scans,
            "phishing_count":   self.phishing_count,
            "suspicious_count": self.suspicious_count,
            "safe_count":       self.safe_count,
            "top_domains":      self.top_domains or [],
        }
