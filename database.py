from datetime import datetime, timedelta, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text, create_engine, func, inspect, or_, text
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
    question = Column(Text)  # stored with PII already masked
    # answered, not_found, blocked_injection or error
    outcome = Column(String, nullable=True)
    retrieved_source = Column(String, nullable=True)
    retrieved_classification = Column(String, nullable=True)
    # True when nothing the user may read answered it, but a restricted document matched better
    access_denied = Column(Boolean, default=False)
    redacted_count = Column(Integer, default=0)
    guardrail_status = Column(String, nullable=True)
    answer_preview = Column(Text, nullable=True)


def init_db():
    Base.metadata.create_all(bind=engine)
    # Audit logs created by the first version have no "outcome" column
    columns = [c["name"] for c in inspect(engine).get_columns("audit_log")]
    if "outcome" not in columns:
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE audit_log ADD COLUMN outcome VARCHAR"))


def log_query(**fields):
    with SessionLocal() as session:
        session.add(AuditLog(**fields))
        session.commit()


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
