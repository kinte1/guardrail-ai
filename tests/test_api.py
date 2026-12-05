import importlib
import unittest
from unittest.mock import mock_open, patch

import database
from fastapi.testclient import TestClient
from pydantic import ValidationError


# Importing the application normally initializes the project database. Keep the
# test import isolated so the real guardrail.db is never touched.
with patch.object(database, "init_db"):
    main = importlib.import_module("main")


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)

    def assert_generic_server_error(self, response, internal_message):
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"detail": "Internal server error"})
        self.assertNotIn(internal_message, response.text)

    def test_valid_protect_request(self):
        with patch.object(main, "process_and_vault_prompt",
                          return_value=("masked prompt", {"__GUARDRAIL_SECRET_0__": "Alice"})) as engine, \
                patch.object(main, "log_transaction") as logger:
            response = self.client.post("/api/protect", json={"prompt": "Alice's request"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            "clean_prompt": "masked prompt",
            "vault": {"__GUARDRAIL_SECRET_0__": "Alice"},
        })
        engine.assert_called_once_with("Alice's request")
        logger.assert_called_once_with(
            "Alice's request", "masked prompt", {"__GUARDRAIL_SECRET_0__": "Alice"}
        )

    def test_valid_restore_request(self):
        with patch.object(main, "restore_ai_response", return_value="Hello Alice") as restore:
            response = self.client.post("/api/restore", json={
                "ai_response": "Hello __GUARDRAIL_SECRET_0__",
                "vault": {"__GUARDRAIL_SECRET_0__": "Alice"},
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"restored_response": "Hello Alice"})
        restore.assert_called_once_with(
            "Hello __GUARDRAIL_SECRET_0__", {"__GUARDRAIL_SECRET_0__": "Alice"}
        )

    def test_missing_required_fields(self):
        self.assertEqual(self.client.post("/api/protect", json={}).status_code, 422)
        self.assertEqual(self.client.post("/api/restore", json={}).status_code, 422)
        self.assertEqual(self.client.post("/api/restore", json={"ai_response": "text"}).status_code, 422)

    def test_unexpected_fields_are_rejected(self):
        protect = self.client.post("/api/protect", json={"prompt": "text", "extra": "value"})
        restore = self.client.post("/api/restore", json={
            "ai_response": "text", "vault": {}, "extra": "value",
        })
        self.assertEqual(protect.status_code, 422)
        self.assertEqual(restore.status_code, 422)

    def test_non_string_text_values_are_rejected(self):
        self.assertEqual(self.client.post("/api/protect", json={"prompt": 123}).status_code, 422)
        for value in (123, None, ["text"], {"text": "value"}):
            with self.subTest(value=value):
                response = self.client.post("/api/restore", json={
                    "ai_response": value, "vault": {},
                })
                self.assertEqual(response.status_code, 422)

    def test_empty_and_whitespace_text_are_rejected(self):
        for value in ("", "   ", "\n\t"):
            with self.subTest(value=repr(value)):
                self.assertEqual(self.client.post("/api/protect", json={"prompt": value}).status_code, 422)
                self.assertEqual(self.client.post("/api/restore", json={
                    "ai_response": value, "vault": {},
                }).status_code, 422)

    def test_text_over_10000_characters_is_rejected(self):
        oversized = "x" * 10_001
        self.assertEqual(self.client.post("/api/protect", json={"prompt": oversized}).status_code, 422)
        self.assertEqual(self.client.post("/api/restore", json={
            "ai_response": oversized, "vault": {},
        }).status_code, 422)

    def test_invalid_vault_structures_and_value_types_are_rejected(self):
        for vault in (None, [], "not a vault", 3):
            with self.subTest(vault=vault):
                response = self.client.post("/api/restore", json={
                    "ai_response": "text", "vault": vault,
                })
                self.assertEqual(response.status_code, 422)
        for value in (1, None, [], {}):
            with self.subTest(value=value):
                response = self.client.post("/api/restore", json={
                    "ai_response": "text", "vault": {"key": value},
                })
                self.assertEqual(response.status_code, 422)

    def test_vault_keys_are_strict_strings(self):
        with self.assertRaises(ValidationError):
            main.RestoreRequest.model_validate({"ai_response": "text", "vault": {3: "value"}})

    def test_engine_failure_returns_generic_error(self):
        with patch.object(main, "process_and_vault_prompt", side_effect=RuntimeError("secret failure detail")):
            response = self.client.post("/api/protect", json={"prompt": "text"})
        self.assert_generic_server_error(response, "secret failure detail")

    def test_audit_logging_failure_does_not_return_success(self):
        with patch.object(main, "process_and_vault_prompt", return_value=("masked", {})), \
                patch.object(main, "log_transaction", side_effect=RuntimeError("database path secret")):
            response = self.client.post("/api/protect", json={"prompt": "text"})
        self.assert_generic_server_error(response, "database path secret")

    def test_restoration_failure_returns_generic_error(self):
        with patch.object(main, "restore_ai_response", side_effect=ValueError("vault secret")):
            response = self.client.post("/api/restore", json={"ai_response": "text", "vault": {}})
        self.assert_generic_server_error(response, "vault secret")

    def test_metrics_failure_returns_generic_error(self):
        with patch.object(main, "get_dashboard_metrics", side_effect=RuntimeError("database details")):
            response = self.client.get("/api/metrics")
        self.assert_generic_server_error(response, "database details")

    def test_metrics_success_response_is_preserved(self):
        metrics = {
            "total_requests": 2,
            "total_leaks_blocked": 3,
            "history": [
                {"timestamp": "2026-12-05T08:00:00+00:00", "leaks": 1},
                {"timestamp": "2026-12-05T08:05:00+00:00", "leaks": 2},
            ],
        }
        with patch.object(main, "get_dashboard_metrics", return_value=metrics) as get_metrics:
            response = self.client.get("/api/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), metrics)
        get_metrics.assert_called_once_with()

    def test_dashboard_file_failure_returns_safe_error(self):
        with patch("builtins.open", side_effect=OSError("/private/project/dashboard.html")):
            response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"detail": "Dashboard unavailable"})
        self.assertNotIn("/private/project", response.text)

    def test_dashboard_serves_html(self):
        with patch("builtins.open", mock_open(read_data="<html>dashboard</html>")):
            response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "<html>dashboard</html>")

    def test_root_success_response_is_preserved(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "GuardRail AI Server is active"})


if __name__ == "__main__":
    unittest.main()
