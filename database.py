from datetime import datetime, timedelta, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text, create_engine, func, inspect, or_, text
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)  # SQLite stores naive datetimes


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utc_now)
    username = Column(String)
    role = Column(String)
    session_id = Column(String, nullable=True)  # same value as in login_log
    question = Column(Text)  # stored with PII already masked
    # answered, not_found, blocked_injection, rate_limited or error
    outcome = Column(String, nullable=True)
    retrieved_source = Column(String, nullable=True)
    retrieved_classification = Column(String, nullable=True)
    # True when nothing the user may read answered it, but a restricted document matched better
    access_denied = Column(Boolean, default=False)
    redacted_count = Column(Integer, default=0)
    guardrail_status = Column(String, nullable=True)
    answer_preview = Column(Text, nullable=True)
    # Recorded for every question, so near misses below the block limit are visible too
    injection_score = Column(Float, nullable=True)
    injection_patterns = Column(String, nullable=True)  # comma-separated pattern names


class LoginLog(Base):
    """Every login attempt. The password is never stored."""

    __tablename__ = "login_log"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utc_now)
    username = Column(String)  # as typed, so it may not exist
    outcome = Column(String)  # success, failed, rate_limited or error
    role = Column(String, nullable=True)
    session_id = Column(String, nullable=True)  # only on success
    client_address = Column(String, nullable=True)


class DocumentAlert(Base):
    """A document that contains instructions for the model. Someone may have planted it."""

    __tablename__ = "document_alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utc_now)
    source = Column(String)  # file name
    classification = Column(String)
    injection_score = Column(Float)
    injection_patterns = Column(String)
    found_during = Column(String)  # ingest, or query if it was left out of an answer
    username = Column(String, nullable=True)  # whose question matched it, for query
    session_id = Column(String, nullable=True)


def init_db():
    Base.metadata.create_all(bind=engine)
    # Audit logs created by earlier versions lack the newer columns
    existing = {c["name"] for c in inspect(engine).get_columns("audit_log")}
    missing = [c for c in AuditLog.__table__.columns if c.name not in existing]
    with engine.begin() as connection:
        for column in missing:
            column_type = column.type.compile(engine.dialect)
            connection.execute(text(f"ALTER TABLE audit_log ADD COLUMN {column.name} {column_type}"))


def _save(record):
    with SessionLocal() as session:
        session.add(record)
        session.commit()


def log_query(**fields):
    _save(AuditLog(**fields))


def log_login(**fields):
    _save(LoginLog(**fields))


def log_document_alert(**fields):
    _save(DocumentAlert(**fields))


def _recent_security_events(session, columns, minutes):
    return (
        session.query(*columns)
        .filter(or_(AuditLog.access_denied.is_(True), AuditLog.outcome == "blocked_injection"))
        .filter(AuditLog.timestamp >= utc_now() - timedelta(minutes=minutes))
    )


def get_all_flagged_users(minutes: int = 5, threshold: int = 3):
    """Users with repeated denied or blocked requests in the recent window."""
    with SessionLocal() as session:
        rows = (
            _recent_security_events(
                session, [AuditLog.username, func.count(AuditLog.id).label("blocked_count")], minutes
            )
            .group_by(AuditLog.username)
            .having(func.count(AuditLog.id) >= threshold)
            .all()
        )
        return [{"username": r.username, "blocked_count": r.blocked_count} for r in rows]
