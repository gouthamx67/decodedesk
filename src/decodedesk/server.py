"""FastAPI server for the self-contained DecodeDesk web UI."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from . import __version__
from .core import DEFAULT_DEPTH, DEFAULT_MAX_NODES, MAX_INPUT_BYTES, analyze
from .report import render_report, to_json

STATIC_DIR = Path(__file__).parent / "static"
INDEX_FILE = STATIC_DIR / "index.html"


class DecodeRequest(BaseModel):
    input: str = Field(min_length=1, max_length=MAX_INPUT_BYTES)
    depth: int = Field(default=DEFAULT_DEPTH, ge=1, le=10)
    powershell: bool = True


class MarkdownRequest(DecodeRequest):
    pass


def _analyze_request(payload: DecodeRequest):
    if not payload.input:
        raise HTTPException(status_code=422, detail="input is empty")
    try:
        data = payload.input.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise HTTPException(status_code=422, detail="input is not valid UTF-8") from exc
    try:
        return analyze(
            data,
            depth=payload.depth,
            max_nodes=DEFAULT_MAX_NODES,
            include_powershell=payload.powershell,
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def create_app() -> FastAPI:
    app = FastAPI(
        title="DecodeDesk",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'"
        )
        return response

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        if not INDEX_FILE.exists():
            raise HTTPException(status_code=500, detail="UI asset missing")
        return FileResponse(INDEX_FILE, media_type="text/html; charset=utf-8")

    @app.get("/api/health", include_in_schema=False)
    def health() -> JSONResponse:
        return JSONResponse(
            {"status": "ok", "version": __version__, "offline": True}
        )

    @app.post("/api/decode", include_in_schema=False)
    def decode(payload: DecodeRequest) -> Response:
        analysis = _analyze_request(payload)
        return Response(
            content=to_json(analysis),
            media_type="application/json; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/markdown", include_in_schema=False)
    def markdown(payload: MarkdownRequest) -> JSONResponse:
        analysis = _analyze_request(payload)
        return JSONResponse(
            {"markdown": render_report(analysis, "markdown")},
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_app()
