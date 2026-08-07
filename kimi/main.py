from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from kimi import __version__
from kimi.api import create_router
from kimi.config import settings
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore

store = SQLiteStore(settings.database_path)
workflow = ScanWorkflow(settings, store)

app = FastAPI(
    title="KIMI",
    summary="Organizational software supply-chain defense control plane",
    version=__version__,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Organization-ID"],
)
app.include_router(create_router(workflow, store))


@app.get("/")
def root() -> dict:
    return {
        "name": "KIMI",
        "version": __version__,
        "health": "/api/v1/health",
        "documentation": "/docs",
    }
