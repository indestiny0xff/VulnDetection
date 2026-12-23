"""VulnDetection: FastAPI app factory."""

from __future__ import annotations

import logging
import pathlib

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db, store
from .config import settings
from .cve import SEED
from .llm import config as llm_config
from .routes.api import router as api_router

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("vulndetection")

STATIC = pathlib.Path(__file__).resolve().parent.parent / "static"


def create_app() -> FastAPI:
    app = FastAPI(title=settings.app_name, docs_url="/api/docs", openapi_url="/api/openapi.json")

    @app.on_event("startup")
    async def _startup() -> None:
        pathlib.Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
        db.init()  # open SQLite, create schema, import any legacy JSON store once
        llm_config.load_file()
        store.seed_cves(SEED)
        cfg = llm_config.resolve()
        log.info("%s starting on http://%s:%s", settings.app_name, settings.host, settings.port)
        log.info("LLM configured: %s", f"{cfg.provider}/{cfg.model}" if cfg else "no (set in Settings)")

    app.include_router(api_router)

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/favicon.svg")
    def favicon() -> FileResponse:
        return FileResponse(STATIC / "favicon.svg", media_type="image/svg+xml")

    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")
    return app


app = create_app()
