"""FastAPI endpoints for protecting prompts and restoring responses."""

from typing import Annotated

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, StrictStr, StringConstraints, field_validator

from database import get_dashboard_metrics, init_db, log_transaction
from engine import process_and_vault_prompt, restore_ai_response


app = FastAPI(title="GuardRail AI API Gateway")
init_db()

RequestText = Annotated[
    StrictStr,
    StringConstraints(min_length=1, max_length=10_000),
]


class ProtectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: RequestText

    @field_validator("prompt")
    @classmethod
    def prompt_must_contain_non_whitespace(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be empty or whitespace-only")
        return value


class RestoreRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_response: RequestText
    vault: dict[StrictStr, StrictStr]

    @field_validator("ai_response")
    @classmethod
    def response_must_contain_non_whitespace(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be empty or whitespace-only")
        return value


@app.post("/api/protect")
async def protect_endpoint(request: ProtectRequest):
    try:
        clean_text, vault = process_and_vault_prompt(request.prompt)
        log_transaction(request.prompt, clean_text, vault)
        return {"clean_prompt": clean_text, "vault": vault}
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error") from None


@app.post("/api/restore")
async def restore_endpoint(request: RestoreRequest):
    try:
        restored_text = restore_ai_response(request.ai_response, request.vault)
        return {"restored_response": restored_text}
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error") from None


@app.get("/api/metrics")
async def metrics_endpoint():
    try:
        return get_dashboard_metrics()
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error") from None


@app.get("/dashboard", response_class=HTMLResponse)
async def serve_dashboard():
    try:
        with open("dashboard.html", "r", encoding="utf-8") as dashboard_file:
            return dashboard_file.read()
    except Exception:
        raise HTTPException(status_code=500, detail="Dashboard unavailable") from None


@app.get("/")
async def root():
    return {"status": "GuardRail AI Server is active"}
