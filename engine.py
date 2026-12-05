"""Sensitive-span redaction and local response restoration."""

import math
import re
from typing import Any

from presidio_analyzer import AnalyzerEngine


_PLACEHOLDER_RE = re.compile(r"__GUARDRAIL_SECRET_[0-9]+__")
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+"
)


def _field(result: Any, name: str, default: Any = None) -> Any:
    """Read a result field without trusting the analyzer's result shape."""
    if isinstance(result, dict):
        return result.get(name, default)
    return getattr(result, name, default)


def _valid_score(value: Any) -> float:
    """Return a finite numeric confidence, defaulting malformed scores to 0."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        score = float(value)
    except (OverflowError, ValueError):
        return 0.0
    return score if math.isfinite(score) else 0.0


def _complete_email(result: Any, extracted: str) -> bool:
    entity = _field(result, "entity_type")
    return entity == "EMAIL_ADDRESS" and _EMAIL_RE.fullmatch(extracted) is not None


def process_and_vault_prompt(user_prompt: str) -> tuple[str, dict]:
    """Detect sensitive spans, replace them with unique tokens, and vault values."""
    analyzer = AnalyzerEngine()
    results = analyzer.analyze(text=user_prompt, language="en")

    candidates: list[dict[str, Any]] = []
    for index, result in enumerate(results):
        start = _field(result, "start")
        end = _field(result, "end")
        if (isinstance(start, bool) or not isinstance(start, int)
                or isinstance(end, bool) or not isinstance(end, int)
                or start < 0 or end <= start or end > len(user_prompt)):
            continue

        extracted = user_prompt[start:end]
        if not extracted.strip():
            continue

        score = _valid_score(_field(result, "score"))
        email = _complete_email(result, extracted)
        entity = _field(result, "entity_type")
        candidates.append({
            "start": start,
            "end": end,
            "value": extracted,
            "score": score,
            "email": email,
            "entity": entity if isinstance(entity, str) else "",
            "index": index,
        })

    # Rank first by complete-email priority, then confidence. Remaining fields
    # make ties deterministic regardless of analyzer iteration order.
    candidates.sort(key=lambda item: (
        not item["email"], -item["score"],
        -(item["end"] - item["start"]), item["start"], item["end"],
        item["entity"], item["value"], item["index"],
    ))

    selected: list[dict[str, Any]] = []
    for candidate in candidates:
        if any(candidate["start"] < chosen["end"]
               and chosen["start"] < candidate["end"] for chosen in selected):
            continue
        selected.append(candidate)
    selected.sort(key=lambda item: item["start"])

    clean_text = user_prompt
    vault: dict[str, str] = {}
    next_number = 0
    for span in reversed(selected):
        while True:
            placeholder = f"__GUARDRAIL_SECRET_{next_number}__"
            next_number += 1
            if placeholder not in user_prompt and placeholder not in vault:
                break
        clean_text = clean_text[:span["start"]] + placeholder + clean_text[span["end"]:]
        vault[placeholder] = span["value"]

    return clean_text, vault


def validate_vault(vault: Any) -> None:
    """Raise ValueError unless every vault entry has a valid token and value."""
    if not isinstance(vault, dict):
        raise ValueError("vault must be a dictionary")
    for key, value in vault.items():
        if not isinstance(key, str) or _PLACEHOLDER_RE.fullmatch(key) is None:
            raise ValueError("vault keys must be complete GuardRail placeholders")
        if not isinstance(value, str) or not value.strip():
            raise ValueError("vault values must be non-empty strings")


def restore_ai_response(ai_response: str, vault: dict) -> str:
    """Restore tokens in one substitution pass, without rescanning inserted text."""
    validate_vault(vault)
    return _PLACEHOLDER_RE.sub(lambda match: vault.get(match.group(0), match.group(0)), ai_response)
