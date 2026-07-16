"""Minimal FastAPI service exposing the analyzer over HTTP.

Run with: uvicorn llm_prompt_guard.api:app --reload
"""
from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from .analyzer import PromptAnalyzer
from .rewriter import suggest_rewrite, summarize_remediations

app = FastAPI(
    title="llm-prompt-guard",
    description="Rule-based security scanner for prompts sent to LLMs.",
    version="0.1.0",
)

_analyzer = PromptAnalyzer()


class ScanRequest(BaseModel):
    text: str


class ScanResponse(BaseModel):
    risk_level: str
    score: int
    is_safe: bool
    findings: list[dict]
    remediations: list[str]
    suggested_rewrite: str | None


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/scan", response_model=ScanResponse)
def scan(req: ScanRequest) -> ScanResponse:
    result = _analyzer.scan(req.text)
    return ScanResponse(
        **result.to_dict(),
        remediations=summarize_remediations(result),
        suggested_rewrite=suggest_rewrite(result),
    )
