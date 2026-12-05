# GuardRail AI

GuardRail AI is a local-first PII detection and redaction API built with Python, FastAPI, Microsoft Presidio Analyzer, and SQLite. It accepts prompt text, detects spans supported by its configured Presidio recognizers, replaces those spans with placeholders, and returns a local vault that can later restore them in a response.

## Problem and solution

People may include names, email addresses, or other sensitive information in text they intend to use with an AI service. Sending that text without review can expose information to another system.

GuardRail AI provides an API step that analyzes submitted text locally and replaces recognized sensitive spans before a caller uses the cleaned text elsewhere. The application does not connect to an AI service or send prompts outside the application. Detection depends on the recognizers and language model available to Presidio and can miss sensitive information or identify text incorrectly.

## Features

- Detects supported sensitive spans with Presidio Analyzer.
- Replaces selected spans with tokens in the form `__GUARDRAIL_SECRET_N__`, avoiding tokens already present in the submitted prompt.
- Returns a caller-held placeholder vault and provides an endpoint to restore vault values in response text.
- Records metadata only: UTC timestamp, original and cleaned text lengths, span count, and a generic classification. Prompt text, cleaned text, vault keys, and sensitive values are not written to the audit table.
- Provides aggregate request and span metrics, with a history of up to the latest 10 records.
- Serves a dashboard that refreshes metrics about every three seconds and shows connection status, summary metrics, and recent request history.
- Validates API input with Pydantic: text must be a non-empty string of at most 10,000 characters, and unexpected request fields are rejected.
- Includes `unittest` coverage for engine behavior, API validation, SQLite logging, and a real API-to-engine-to-database workflow.

## Architecture

1. A caller sends text to `POST /api/protect`.
2. `main.py` validates the request, calls the redaction engine, writes an audit record, and returns the cleaned text and vault.
3. `engine.py` runs Presidio Analyzer in English, validates and resolves detected spans, replaces the selected spans, and implements vault validation and restoration.
4. The caller retains the vault and can send it with an AI response to `POST /api/restore`. The restore endpoint substitutes matching placeholders in one pass; inserted values are not scanned again.
5. `database.py` stores metadata in SQLite and returns totals plus the latest 10 history records through `GET /api/metrics`.
6. `dashboard.html` requests metrics from the API and displays status, totals, and recent recorded activity. It does not submit prompts or communicate with an AI service.

`main.py` initializes the database when the application module is imported. The default database path is the relative file `guardrail.db` in the process working directory.

## Technology stack

- Python 3.12
- FastAPI and Uvicorn
- Pydantic v2
- Microsoft Presidio Analyzer
- spaCy with Presidio's default English model, `en_core_web_lg`
- SQLite through Python's built-in `sqlite3` module
- Built-in `unittest` and FastAPI's `TestClient` for tests
- Plain HTML, CSS, and JavaScript for the dashboard

Runtime version constraints are listed in `requirements.txt`. Test client dependencies are listed in `requirements-dev.txt`.

## Installation on Ubuntu or Linux

Install Python, pip, and virtual environment support if they are not already available:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

Clone the repository, create and activate a virtual environment, and install the project and test dependencies:

```bash
git clone <repository-url>
cd guardrail-ai
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

Presidio's default analyzer configuration selects the spaCy `en_core_web_lg` model for English. Install it explicitly before starting the API:

```bash
python -m spacy download en_core_web_lg
```

The model is not listed as a pip requirement in this project. Presidio's spaCy engine may also attempt to download it at runtime if it is missing, so installing it explicitly makes the setup step clear.

## Run the application

From the repository root with the virtual environment active:

```bash
uvicorn main:app --reload
```

Local URLs:

- API root: <http://127.0.0.1:8000/>
- Swagger UI: <http://127.0.0.1:8000/docs>
- Dashboard: <http://127.0.0.1:8000/dashboard>

The SQLite file is created relative to the current working directory when `main.py` initializes the database.

## API

### `POST /api/protect`

Request body:

```json
{
  "prompt": "Text to inspect"
}
```

On success, returns `200` with `clean_prompt` and `vault`:

```json
{
  "clean_prompt": "Text with recognized spans replaced",
  "vault": {
    "__GUARDRAIL_SECRET_0__": "recognized source text"
  }
}
```

The placeholder numbering and detected spans depend on the input and Presidio results. A successful protect operation is audited before its response is returned. Invalid requests receive FastAPI's `422` validation response. Processing or audit failures return a generic `500` response.

### `POST /api/restore`

Request body:

```json
{
  "ai_response": "Response text containing a returned placeholder",
  "vault": {
    "__GUARDRAIL_SECRET_0__": "recognized source text"
  }
}
```

On success, returns `200` with a `restored_response` string. The request model requires a string response and a dictionary of string keys and values. The engine validates the complete placeholder format and rejects empty or whitespace-only vault values. Unexpected internal or engine validation errors are returned as a generic `500` response; they do not expose exception details.

### `GET /api/metrics`

Returns `200` with the current aggregate and recent history fields:

```json
{
  "total_requests": 0,
  "total_leaks_blocked": 0,
  "history": []
}
```

`total_leaks_blocked` is retained for compatibility and counts detected and replaced spans. It does not represent independently verified external leaks prevented. History items contain `timestamp` and `leaks`, are ordered oldest to newest, and include at most the latest 10 records.

### `GET /dashboard`

Returns the dashboard HTML. If the file cannot be loaded, the API returns a generic `500` error.

### `GET /`

Returns the application status:

```json
{
  "status": "GuardRail AI Server is active"
}
```

For validation and error details, see the automatically generated Swagger UI at `/docs` while the server is running.

## Tests

Run the complete built-in unittest suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

The integration test uses the real Presidio analyzer and an isolated temporary SQLite database. It requires the spaCy model described above. Unit tests mock analyzer results or API collaborators where appropriate.

## Limitations and security considerations

- Detection depends on Presidio's configured recognizers and the installed language model. It is probabilistic and is not guaranteed to find every sensitive value or classify every span correctly.
- This project is an API, not a transparent network proxy. It does not automatically intercept traffic to third-party LLMs.
- The application does not itself send prompts to an external LLM. A caller would have to take the cleaned prompt and use it with another service.
- The API has no authentication or authorization. Restrict access appropriately before exposing it beyond a trusted local development environment.
- The vault contains the original detected values and is returned to the API caller. It is not stored in the audit database. A caller must retain it and provide it to the restore endpoint when needed.
- Audit logging stores lengths, the number of replaced spans, a generic classification, and a UTC timestamp. It does not store prompt or vault content. The database file itself should still be protected with appropriate filesystem access controls.
- The restore endpoint substitutes placeholders present in the supplied response. It does not verify that an external model used a placeholder faithfully or that a restored response is safe to disclose.
- The metrics and dashboard are operational visibility tools. Span counts are not measurements of attacks or leaks prevented.

## Future improvements

These are potential follow-on capabilities and are not implemented features:

- Add optional integrations or a transparent proxy layer for supported LLM clients.
- Make Presidio recognizers, languages, and thresholds configurable.
- Add deployment configuration, authentication, and operational monitoring for shared environments.
- Expand validation and integration coverage across model and recognizer configurations.
