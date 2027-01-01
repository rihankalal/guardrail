import sqlite3

from sqlalchemy import create_engine

import database


def test_old_audit_log_gains_the_new_columns_and_keeps_its_rows(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, username VARCHAR, question TEXT)")
        db.execute("INSERT INTO audit_log VALUES (1, 'bob', 'old question')")
    engine = create_engine(f"sqlite:///{path}")
    monkeypatch.setattr(database, "engine", engine)
    database.init_db()
    database.init_db()  # running it again changes nothing
    engine.dispose()
    with sqlite3.connect(path) as db:
        row = db.execute("SELECT question, session_id, injection_score FROM audit_log").fetchall()
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert row == [("old question", None, None)]
    assert {"login_log", "document_alerts"} <= tables
