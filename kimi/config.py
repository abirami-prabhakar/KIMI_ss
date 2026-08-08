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
    twin_url: str | None = None
    twin_timeout_seconds: float = 300.0
    enable_external_intel: bool = True
    enable_demo_intel: bool = False
    enable_registry_intel: bool = True
    enable_scorecard_intel: bool = True
    enable_socket_intel: bool = True
    enable_exploit_intel: bool = True
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str = ""
    scorecard_api_url: str = "https://api.scorecard.dev/projects"
    socket_api_url: str = "https://api.socket.dev/v0"
    socket_api_key: str = ""
    github_api_url: str = "https://api.github.com"
    github_token: str = ""
    github_webhook_secret: str = ""
    github_sync_root: Path | None = None
    github_max_archive_bytes: int = 50 * 1024 * 1024
    automation_poll_seconds: float = 15.0
    enable_ai_review: bool = False
    ai_api_url: str = "https://api.openai.com/v1/responses"
    ai_api_key: str = ""
    ai_model: str = "gpt-5.6-terra"
    ai_timeout_seconds: float = 60.0
    ai_max_files: int = 30
    ai_max_characters: int = 180_000
    auth_mode: str = "disabled"
    api_keys_json: str = "{}"
    oidc_userinfo_url: str = ""
    oidc_roles_claim: str = "roles"
    oidc_organizations_claim: str = "organization_ids"
    enable_github_writes: bool = False
    github_write_token: str = ""
    auto_merge_low_risk: bool = False
    enable_deployments: bool = False
    deployment_webhook_url: str = ""
    rollback_webhook_url: str = ""
    deployment_webhook_secret: str = ""
    auto_rollback_unhealthy_canary: bool = False
    signing_private_key_pem_b64: str = ""

    @property
    def ai_review_configured(self) -> bool:
        return self.enable_ai_review and bool(
            self.ai_api_url and self.ai_api_key and self.ai_model
        )

    @property
    def socket_intel_configured(self) -> bool:
        return self.enable_socket_intel and bool(self.socket_api_url and self.socket_api_key)

    @property
    def authentication_configured(self) -> bool:
        if self.auth_mode == "api_key":
            return self.api_keys_json.strip() not in {"", "{}"}
        if self.auth_mode == "oidc_userinfo":
            return bool(self.oidc_userinfo_url)
        return False

    @property
    def github_writes_configured(self) -> bool:
        return self.enable_github_writes and bool(self.github_api_url and self.github_write_token)

    @property
    def deployment_configured(self) -> bool:
        return self.enable_deployments and bool(
            self.deployment_webhook_url
            and self.rollback_webhook_url
            and self.deployment_webhook_secret
        )

    @property
    def artifact_signing_configured(self) -> bool:
        return bool(self.signing_private_key_pem_b64)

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
            twin_url=os.getenv("KIMI_TWIN_URL") or None,
            twin_timeout_seconds=max(
                5.0, float(os.getenv("KIMI_TWIN_TIMEOUT_SECONDS", "300"))
            ),
            enable_external_intel=os.getenv(
                "KIMI_ENABLE_EXTERNAL_INTEL", "true"
            ).lower()
            == "true",
            enable_demo_intel=os.getenv("KIMI_ENABLE_DEMO_INTEL", "false").lower()
            == "true",
            enable_registry_intel=os.getenv(
                "KIMI_ENABLE_REGISTRY_INTEL", "true"
            ).lower()
            == "true",
            enable_scorecard_intel=os.getenv(
                "KIMI_ENABLE_SCORECARD_INTEL", "true"
            ).lower()
            == "true",
            enable_socket_intel=os.getenv(
                "KIMI_ENABLE_SOCKET_INTEL", "true"
            ).lower()
            == "true",
            enable_exploit_intel=os.getenv(
                "KIMI_ENABLE_EXPLOIT_INTEL", "true"
            ).lower()
            == "true",
            cisa_kev_url=os.getenv(
                "KIMI_CISA_KEV_URL",
                "https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json",
            ),
            epss_api_url=os.getenv(
                "KIMI_EPSS_API_URL", "https://api.first.org/data/v1/epss"
            ),
            nvd_api_url=os.getenv(
                "KIMI_NVD_API_URL",
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
            ),
            nvd_api_key=os.getenv("KIMI_NVD_API_KEY", ""),
            scorecard_api_url=os.getenv(
                "KIMI_SCORECARD_API_URL", "https://api.scorecard.dev/projects"
            ),
            socket_api_url=os.getenv("KIMI_SOCKET_API_URL", "https://api.socket.dev/v0"),
            socket_api_key=os.getenv("KIMI_SOCKET_API_KEY", ""),
            github_api_url=os.getenv("KIMI_GITHUB_API_URL", "https://api.github.com"),
            github_token=os.getenv("KIMI_GITHUB_TOKEN", ""),
            github_webhook_secret=os.getenv("KIMI_GITHUB_WEBHOOK_SECRET", ""),
            github_sync_root=Path(
                os.getenv("KIMI_GITHUB_SYNC_ROOT", str(workspace / ".kimi-synced"))
            ).resolve(),
            github_max_archive_bytes=max(
                1_048_576,
                int(os.getenv("KIMI_GITHUB_MAX_ARCHIVE_BYTES", str(50 * 1024 * 1024))),
            ),
            automation_poll_seconds=max(
                1.0, float(os.getenv("KIMI_AUTOMATION_POLL_SECONDS", "15"))
            ),
            enable_ai_review=os.getenv("KIMI_ENABLE_AI_REVIEW", "false").lower()
            == "true",
            ai_api_url=os.getenv(
                "KIMI_AI_API_URL", "https://api.openai.com/v1/responses"
            ),
            ai_api_key=os.getenv("KIMI_AI_API_KEY", ""),
            ai_model=os.getenv("KIMI_AI_MODEL", "gpt-5.6-terra"),
            ai_timeout_seconds=max(
                5.0, float(os.getenv("KIMI_AI_TIMEOUT_SECONDS", "60"))
            ),
            ai_max_files=max(1, int(os.getenv("KIMI_AI_MAX_FILES", "30"))),
            ai_max_characters=max(
                10_000, int(os.getenv("KIMI_AI_MAX_CHARACTERS", "180000"))
            ),
            auth_mode=os.getenv("KIMI_AUTH_MODE", "disabled"),
            api_keys_json=os.getenv("KIMI_API_KEYS_JSON", "{}"),
            oidc_userinfo_url=os.getenv("KIMI_OIDC_USERINFO_URL", ""),
            oidc_roles_claim=os.getenv("KIMI_OIDC_ROLES_CLAIM", "roles"),
            oidc_organizations_claim=os.getenv(
                "KIMI_OIDC_ORGANIZATIONS_CLAIM", "organization_ids"
            ),
            enable_github_writes=os.getenv(
                "KIMI_ENABLE_GITHUB_WRITES", "false"
            ).lower()
            == "true",
            github_write_token=os.getenv("KIMI_GITHUB_WRITE_TOKEN", ""),
            auto_merge_low_risk=os.getenv(
                "KIMI_AUTO_MERGE_LOW_RISK", "false"
            ).lower()
            == "true",
            enable_deployments=os.getenv(
                "KIMI_ENABLE_DEPLOYMENTS", "false"
            ).lower()
            == "true",
            deployment_webhook_url=os.getenv("KIMI_DEPLOYMENT_WEBHOOK_URL", ""),
            rollback_webhook_url=os.getenv("KIMI_ROLLBACK_WEBHOOK_URL", ""),
            deployment_webhook_secret=os.getenv("KIMI_DEPLOYMENT_WEBHOOK_SECRET", ""),
            auto_rollback_unhealthy_canary=os.getenv(
                "KIMI_AUTO_ROLLBACK_UNHEALTHY_CANARY", "false"
            ).lower()
            == "true",
            signing_private_key_pem_b64=os.getenv(
                "KIMI_SIGNING_PRIVATE_KEY_PEM_B64", ""
            ),
        )


settings = Settings.from_env()
