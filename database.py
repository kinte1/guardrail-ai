"""SQLite persistence for GuardRail's metadata-only audit log."""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

DB_FILE = "guardrail.db"


@contextmanager
def _connection() -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection, committing on success and always closing it."""
    conn = sqlite3.connect(DB_FILE)
    try:
        yield conn
        conn.commit()
    except BaseException:
        # Preserve the operation's exception even if rollback itself fails.
        try:
            conn.rollback()
        except BaseException:
            pass
        raise
    finally:
        try:
            conn.close()
        except BaseException:
            # A close failure must not replace the original operation failure.
            pass


def init_db() -> None:
    """Create the existing audit table if it does not already exist."""
    with _connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                original_length INTEGER NOT NULL,
                clean_length INTEGER NOT NULL,
                leaks_blocked_count INTEGER NOT NULL,
                leak_types TEXT
            )
        """)


def log_transaction(original_text: str, clean_text: str, vault: dict) -> None:
    """Store lengths and span count only; prompt and vault contents are omitted."""
    classification = "PII Detected" if vault else "None"
    with _connection() as conn:
        conn.execute("""
            INSERT INTO audit_logs
                (timestamp, original_length, clean_length, leaks_blocked_count, leak_types)
            VALUES (?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            len(original_text),
            len(clean_text),
            len(vault),
            classification,
        ))


def get_dashboard_metrics() -> dict:
    """Return aggregate audit metrics and the last ten records chronologically.

    ``total_leaks_blocked`` is retained for frontend compatibility. It counts
    detected and replaced spans, not independently verified external leaks
    prevented.
    """
    with _connection() as conn:
        total_requests, total_spans = conn.execute(
            "SELECT COUNT(*), SUM(leaks_blocked_count) FROM audit_logs"
        ).fetchone()
        raw_history = conn.execute(
            "SELECT timestamp, leaks_blocked_count "
            "FROM audit_logs ORDER BY id DESC LIMIT 10"
        ).fetchall()

    history = [
        {"timestamp": timestamp, "leaks": spans or 0}
        for timestamp, spans in reversed(raw_history)
    ]
    return {
        "total_requests": total_requests or 0,
        "total_leaks_blocked": total_spans or 0,
        "history": history,
    }
