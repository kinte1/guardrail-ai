import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import database


_sqlite_connect = sqlite3.connect


class TrackingConnection(sqlite3.Connection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.was_closed = False
        self.rollback_calls = 0

    def close(self):
        self.was_closed = True
        return super().close()

    def rollback(self):
        self.rollback_calls += 1
        return super().rollback()


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "isolated.db")
        self.db_file_patch = patch.object(database, "DB_FILE", self.db_path)
        self.db_file_patch.start()
        self.addCleanup(self.db_file_patch.stop)
        self.addCleanup(self.temp_dir.cleanup)
        database.init_db()

    def rows(self):
        with _sqlite_connect(self.db_path) as conn:
            return conn.execute(
                "SELECT timestamp, original_length, clean_length, "
                "leaks_blocked_count, leak_types FROM audit_logs ORDER BY id"
            ).fetchall()

    def test_table_creation_preserves_schema(self):
        with _sqlite_connect(self.db_path) as conn:
            info = conn.execute("PRAGMA table_info(audit_logs)").fetchall()
        self.assertEqual(
            [column[1] for column in info],
            ["id", "timestamp", "original_length", "clean_length",
             "leaks_blocked_count", "leak_types"],
        )

    def test_logging_transaction_stores_metadata(self):
        original = "PROMPT_SECRET_UNIQUE_91"
        clean = "CLEAN_TEXT_UNIQUE_42"
        placeholder = "__GUARDRAIL_SECRET_0__"
        sensitive_value = "sensitive_value_unique_77"
        database.log_transaction(original, clean, {placeholder: sensitive_value})

        rows = self.rows()
        self.assertEqual(len(rows), 1)
        timestamp, original_length, clean_length, spans, classification = rows[0]
        self.assertEqual((original_length, clean_length, spans, classification),
                         (len(original), len(clean), 1, "PII Detected"))
        stored_data = repr(rows)
        for secret in (original, clean, placeholder, sensitive_value):
            self.assertNotIn(secret, stored_data)

    def test_empty_database_metrics(self):
        self.assertEqual(database.get_dashboard_metrics(), {
            "total_requests": 0,
            "total_leaks_blocked": 0,
            "history": [],
        })

    def test_totals_across_multiple_transactions(self):
        database.log_transaction("one", "clean", {"a": "A", "b": "B"})
        database.log_transaction("two", "safe", {})
        database.log_transaction("three", "masked", {"c": "C"})
        metrics = database.get_dashboard_metrics()
        self.assertEqual(metrics["total_requests"], 3)
        self.assertEqual(metrics["total_leaks_blocked"], 3)
        self.assertEqual([item["leaks"] for item in metrics["history"]], [2, 0, 1])

    def test_history_is_limited_to_ten_and_oldest_to_newest(self):
        for index in range(12):
            database.log_transaction(str(index), "clean", {"x": "value"} if index % 2 else {})
        metrics = database.get_dashboard_metrics()
        self.assertEqual(len(metrics["history"]), 10)
        self.assertEqual([row["leaks"] for row in metrics["history"]],
                         [index % 2 for index in range(2, 12)])
        timestamps = [row["timestamp"] for row in metrics["history"]]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_timestamp_has_explicit_utc_offset(self):
        database.log_transaction("prompt", "clean", {})
        timestamp = self.rows()[0][0]
        self.assertTrue(timestamp.endswith("+00:00"), timestamp)

    def test_connection_closes_after_success(self):
        connections = []

        def connect(path):
            conn = _sqlite_connect(path, factory=TrackingConnection)
            connections.append(conn)
            return conn

        with patch("database.sqlite3.connect", side_effect=connect):
            database.log_transaction("prompt", "clean", {})
        self.assertEqual(len(connections), 1)
        self.assertTrue(connections[0].was_closed)

    def test_connection_closes_and_rolls_back_after_failure(self):
        with _sqlite_connect(self.db_path) as conn:
            conn.execute("""
                CREATE TRIGGER reject_audit_insert BEFORE INSERT ON audit_logs
                BEGIN SELECT RAISE(ABORT, 'synthetic insert failure'); END
            """)

        connections = []

        def connect(path):
            conn = _sqlite_connect(path, factory=TrackingConnection)
            connections.append(conn)
            return conn

        with patch("database.sqlite3.connect", side_effect=connect):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "synthetic insert failure"):
                database.log_transaction("prompt", "clean", {})

        self.assertEqual(len(connections), 1)
        self.assertTrue(connections[0].was_closed)
        self.assertEqual(connections[0].rollback_calls, 1)
        with _sqlite_connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
