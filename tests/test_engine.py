import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine import process_and_vault_prompt, restore_ai_response


def detection(start, end, entity="PERSON", score=0.5):
    return SimpleNamespace(start=start, end=end, entity_type=entity, score=score)


class EngineTests(unittest.TestCase):
    def redact(self, prompt, results):
        analyzer = patch("engine.AnalyzerEngine").start()
        self.addCleanup(patch.stopall)
        analyzer.return_value.analyze.return_value = results
        return process_and_vault_prompt(prompt)

    def test_independent_detections(self):
        text, vault = self.redact("Alice called Bob", [detection(0, 5), detection(13, 16)])
        self.assertEqual(text, "__GUARDRAIL_SECRET_1__ called __GUARDRAIL_SECRET_0__")
        self.assertEqual(vault, {"__GUARDRAIL_SECRET_0__": "Bob", "__GUARDRAIL_SECRET_1__": "Alice"})

    def test_adjacent_detections_are_preserved(self):
        text, vault = self.redact("AliceBob", [detection(0, 5), detection(5, 8)])
        self.assertEqual(text, "__GUARDRAIL_SECRET_1____GUARDRAIL_SECRET_0__")
        self.assertEqual(set(vault.values()), {"Alice", "Bob"})

    def test_complete_email_wins_overlapping_fragments(self):
        prompt = "mail a.person@example.com now"
        start = prompt.index("a.person")
        end = start + len("a.person@example.com")
        text, vault = self.redact(prompt, [
            detection(start, start + 8, "PERSON", 0.99),
            detection(start + 9, end, "DOMAIN", 0.99),
            detection(start, end, "EMAIL_ADDRESS", 0.1),
        ])
        self.assertEqual(text, "mail __GUARDRAIL_SECRET_0__ now")
        self.assertEqual(list(vault.values()), ["a.person@example.com"])

    def test_higher_confidence_resolves_overlap(self):
        prompt = "abcdefgh"
        text, vault = self.redact(prompt, [detection(0, 5, score=0.4), detection(3, 8, score=0.9)])
        self.assertEqual(text, "abc__GUARDRAIL_SECRET_0__")
        self.assertEqual(vault["__GUARDRAIL_SECRET_0__"], "defgh")

    def test_equal_confidence_tie_breaking_is_deterministic(self):
        prompt = "abcdefgh"
        spans = [detection(0, 5, "ZED", 0.7), detection(3, 8, "ALPHA", 0.7)]
        first = self.redact(prompt, spans)
        second = self.redact(prompt, list(reversed(spans)))
        self.assertEqual(first, second)
        self.assertEqual(first[1]["__GUARDRAIL_SECRET_0__"], "abcde")

    def test_invalid_coordinates_and_malformed_results_are_ignored(self):
        prompt = "Alice"
        results = [
            detection(True, 2), detection(-1, 2), detection(3, 2),
            detection(0, 6), detection(0.0, 2), None,
            {"start": 0, "end": 2},
            detection(0, 5, score=float("nan")),
        ]
        text, vault = self.redact(prompt, results)
        self.assertEqual(text, "__GUARDRAIL_SECRET_0__")
        self.assertEqual(vault["__GUARDRAIL_SECRET_0__"], "Alice")

    def test_empty_and_whitespace_detections_are_ignored(self):
        prompt = "  Alice"
        text, vault = self.redact(prompt, [detection(0, 2), detection(2, 7)])
        self.assertEqual(text, "  __GUARDRAIL_SECRET_0__")
        self.assertEqual(list(vault.values()), ["Alice"])

    def test_existing_placeholder_like_text_is_skipped(self):
        prompt = "__GUARDRAIL_SECRET_0__ Alice"
        start = prompt.index("Alice")
        text, vault = self.redact(prompt, [detection(start, len(prompt))])
        self.assertEqual(text, "__GUARDRAIL_SECRET_0__ __GUARDRAIL_SECRET_1__")
        self.assertEqual(vault, {"__GUARDRAIL_SECRET_1__": "Alice"})

    def test_correct_restoration(self):
        self.assertEqual(
            restore_ai_response("Hello __GUARDRAIL_SECRET_0__", {"__GUARDRAIL_SECRET_0__": "Alice"}),
            "Hello Alice",
        )

    def test_empty_vault(self):
        self.assertEqual(restore_ai_response("unchanged", {}), "unchanged")

    def test_invalid_vault_types_keys_and_values(self):
        invalid_vaults = [
            None,
            [],
            {"prefix __GUARDRAIL_SECRET_0__": "x"},
            {"__GUARDRAIL_SECRET_x__": "x"},
            {"__GUARDRAIL_SECRET_0__": ""},
            {"__GUARDRAIL_SECRET_0__": "   "},
            {"__GUARDRAIL_SECRET_0__": None},
            {1: "x"},
        ]
        for vault in invalid_vaults:
            with self.subTest(vault=vault), self.assertRaises(ValueError):
                restore_ai_response("response", vault)

    def test_restoration_is_single_pass(self):
        vault = {
            "__GUARDRAIL_SECRET_0__": "value contains __GUARDRAIL_SECRET_1__",
            "__GUARDRAIL_SECRET_1__": "second value",
        }
        self.assertEqual(
            restore_ai_response("__GUARDRAIL_SECRET_0__", vault),
            "value contains __GUARDRAIL_SECRET_1__",
        )


if __name__ == "__main__":
    unittest.main()
