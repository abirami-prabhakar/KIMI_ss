from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from kimi import __version__
from kimi.api import create_router
from kimi.config import settings
from kimi.services.auth import AuthenticationMiddleware, Authenticator
from kimi.services.automation import GitHubAutomationService
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore

store = SQLiteStore(settings.database_path)
store.recover_running_scans()
workflow = ScanWorkflow(settings, store)
automation = GitHubAutomationService(settings, store, workflow)
authenticator = Authenticator(
    mode=settings.auth_mode,
    api_keys_json=settings.api_keys_json,
    oidc_userinfo_url=settings.oidc_userinfo_url,
    oidc_roles_claim=settings.oidc_roles_claim,
    oidc_organizations_claim=settings.oidc_organizations_claim,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await automation.start()
    yield
    await automation.stop()

app = FastAPI(
    title="KIMI",
    summary="Organizational software supply-chain defense control plane",
    version=__version__,
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-Organization-ID"],
)
app.add_middleware(AuthenticationMiddleware, authenticator=authenticator)
app.include_router(create_router(workflow, store, automation))


@app.get("/")
def root() -> dict:
    return {
        "name": "KIMI",
        "version": __version__,
        "health": "/api/v1/health",
        "documentation": "/docs",
    }
