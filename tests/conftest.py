"""Runs the real app with an in-memory Qdrant and a fake LLM, so Docker and Ollama are not needed."""
import os
import tempfile

os.environ["SECRET_KEY"] = "test-only-secret-" + "x" * 32
os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/audit_test.db"

import pytest
import qdrant_client

memory_client = qdrant_client.QdrantClient(":memory:")
qdrant_client.QdrantClient = lambda *args, **kwargs: memory_client

from fastapi.testclient import TestClient

import main
from database import AuditLog, DocumentAlert, LoginLog, SessionLocal
from ingest import ingest

ingest(memory_client, main.model)


class FakeLLM:
    """Records every prompt. By default it behaves as badly as possible: it prints its whole context."""

    def __init__(self):
        self.prompts = []
        self.answer = None
        self.verdict = "GROUNDED"

    def __call__(self, prompt):
        self.prompts.append(prompt)
        if prompt.startswith("Check an answer"):
            return self.verdict
        if self.answer is not None:
            return self.answer
        return prompt.split("Documents:\n")[1].split("\n\nQuestion:")[0]


@pytest.fixture
def llm(monkeypatch):
    fake = FakeLLM()
    monkeypatch.setattr(main, "call_ollama", fake)
    return fake


@pytest.fixture
def api():
    with SessionLocal() as session:
        for table in (AuditLog, LoginLog, DocumentAlert):
            session.query(table).delete()
        session.commit()
    for limiter in (main.login_limit_by_username, main.login_limit_by_address, main.question_limit):
        limiter.reset()
    return TestClient(main.app)


@pytest.fixture
def ask(api, llm):
    def _ask(user, question):
        token = api.post("/login", json={"username": user, "password": "password123"}).json()["access_token"]
        return api.post("/query", json={"question": question}, headers={"Authorization": f"Bearer {token}"})
    return _ask


@pytest.fixture
def rows():
    """All rows of one table, oldest first."""
    def _rows(table):
        with SessionLocal() as session:
            return session.query(table).order_by(table.id).all()
    return _rows


@pytest.fixture
def last_log():
    def _last_log():
        with SessionLocal() as session:
            return session.query(AuditLog).order_by(AuditLog.id.desc()).first()
    return _last_log
