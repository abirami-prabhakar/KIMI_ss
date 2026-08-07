from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Settings:
    workspace_root: Path
    database_path: Path
    allow_local_execution: bool
    osv_api_url: str
    monte_carlo_runs: int
    cors_origins: tuple[str, ...]

    @classmethod
    def from_env(cls) -> Settings:
        workspace = Path(os.getenv("KIMI_WORKSPACE_ROOT", Path.cwd())).resolve()
        database = Path(
            os.getenv("KIMI_DATABASE_PATH", workspace / "data" / "kimi.db")
        ).resolve()
        origins = os.getenv("KIMI_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
        return cls(
            workspace_root=workspace,
            database_path=database,
            allow_local_execution=os.getenv("KIMI_ALLOW_LOCAL_EXECUTION", "false").lower()
            == "true",
            osv_api_url=os.getenv("KIMI_OSV_API_URL", "https://api.osv.dev/v1/querybatch"),
            monte_carlo_runs=max(100, int(os.getenv("KIMI_MONTE_CARLO_RUNS", "5000"))),
            cors_origins=tuple(origin.strip() for origin in origins.split(",") if origin.strip()),
        )


settings = Settings.from_env()
