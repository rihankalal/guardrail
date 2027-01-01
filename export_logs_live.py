import time
from datetime import datetime

import pandas as pd

from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE

from database import AuditLog, DocumentAlert, LoginLog, SessionLocal, init_db

REFRESH_SECONDS = 10
FILENAME = "audit_log_export.xlsx"

# Sheet name -> table and {heading: column}
SHEETS = {
    "Questions": (AuditLog, {
        "Timestamp": "timestamp",
        "Username": "username",
        "Role": "role",
        "Session ID": "session_id",
        "Question": "question",
        "Outcome": "outcome",
        "Retrieved Source": "retrieved_source",
        "Document Classification": "retrieved_classification",
        "Access Denied": "access_denied",
        "Injection Score": "injection_score",
        "Injection Patterns": "injection_patterns",
        "PII Redacted Count": "redacted_count",
        "Guardrail Status": "guardrail_status",
        "Answer Preview": "answer_preview",
    }),
    "Logins": (LoginLog, {
        "Timestamp": "timestamp",
        "Username": "username",
        "Outcome": "outcome",
        "Role": "role",
        "Session ID": "session_id",
        "Client Address": "client_address",
    }),
    "Document alerts": (DocumentAlert, {
        "Timestamp": "timestamp",
        "File": "source",
        "Classification": "classification",
        "Injection Score": "injection_score",
        "Injection Patterns": "injection_patterns",
        "Found During": "found_during",
        "Username": "username",
        "Session ID": "session_id",
    }),
}


def safe_cell(value):
    """Usernames and questions are typed by anyone, so Excel must not run them as formulas."""
    if not isinstance(value, str):
        return value
    value = ILLEGAL_CHARACTERS_RE.sub("", value)
    return f"'{value}" if value.startswith("=") else value


def read_table(table, columns):
    with SessionLocal() as session:
        rows = session.query(table).order_by(table.timestamp.desc()).all()
        return pd.DataFrame(
            [{heading: safe_cell(getattr(row, name)) for heading, name in columns.items()} for row in rows],
            columns=list(columns),
        )


def export_once():
    sheets = {name: read_table(*source) for name, source in SHEETS.items()}
    now = datetime.now().strftime("%H:%M:%S")
    try:
        with pd.ExcelWriter(FILENAME, engine="openpyxl") as writer:
            for name, data in sheets.items():
                data.to_excel(writer, sheet_name=name, index=False)
        counts = ", ".join(f"{len(data)} {name.lower()}" for name, data in sheets.items())
        print(f"[{now}] Exported {counts} to {FILENAME}")
    except PermissionError:
        print(f"[{now}] Skipped: {FILENAME} is open in Excel and locked. Close it to allow the next write.")


if __name__ == "__main__":
    init_db()
    print(f"Auto-exporting the logs to {FILENAME} every {REFRESH_SECONDS}s. Press Ctrl+C to stop.")
    while True:
        export_once()
        time.sleep(REFRESH_SECONDS)
