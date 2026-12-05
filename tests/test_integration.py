import importlib
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import database
from engine import validate_vault
from fastapi.testclient import TestClient


class GuardRailIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "integration.db")
        self.db_file_patch = patch.object(database, "DB_FILE", self.db_path)
        self.db_file_patch.start()
        self.addCleanup(self.db_file_patch.stop)
        self.addCleanup(self.temp_dir.cleanup)

        # main.py calls init_db() during import. The DB_FILE patch is active
        # before import so even that side effect uses only this temporary DB.
        self.main = importlib.import_module("main")
        # If another test imported main earlier, initialize this fresh test DB.
        database.init_db()
        self.client = TestClient(self.main.app)

    def test_protect_restore_metrics_and_metadata_only_audit(self):
        email = "guardrail.integration@example.com"
        prompt = f"Please contact {email} about the quarterly report."

        protect_response = self.client.post("/api/protect", json={"prompt": prompt})
        self.assertEqual(protect_response.status_code, 200, protect_response.text)
        protected = protect_response.json()
        clean_prompt = protected["clean_prompt"]
        vault = protected["vault"]

        self.assertNotIn(email, clean_prompt)
        self.assertIn(email, vault.values())
        self.assertTrue(vault)
        validate_vault(vault)

        restore_response = self.client.post("/api/restore", json={
            "ai_response": clean_prompt,
            "vault": vault,
        })
        self.assertEqual(restore_response.status_code, 200, restore_response.text)
        restored = restore_response.json()["restored_response"]
        self.assertEqual(restored, prompt)
        self.assertIn(email, restored)

        metrics_response = self.client.get("/api/metrics")
        self.assertEqual(metrics_response.status_code, 200, metrics_response.text)
        metrics = metrics_response.json()
        self.assertEqual(metrics["total_requests"], 1)
        self.assertEqual(metrics["total_leaks_blocked"], len(vault))
        self.assertEqual(len(metrics["history"]), 1)
        self.assertEqual(metrics["history"][0]["leaks"], len(vault))

        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT timestamp, original_length, clean_length, "
                "leaks_blocked_count, leak_types FROM audit_logs"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        stored_record = repr(rows[0])
        self.assertNotIn(email, stored_record)
        self.assertNotIn(prompt, stored_record)
        self.assertNotIn(clean_prompt, stored_record)
        self.assertTrue(all(placeholder not in stored_record for placeholder in vault))


if __name__ == "__main__":
    unittest.main()
