"""Runtime configuration, read from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
DATA_FILES = PACKAGE_DIR / "data"
USER_AGENT = "vigil-scanner/0.1 (+https://github.com/Funkevi/vigil)"


def _env_list(name: str) -> list[str]:
    raw = os.environ.get(name, "")
    return [x.strip() for x in raw.split(",") if x.strip()]


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("VIGIL_DATA_DIR", REPO_ROOT / ".data")))
    api_token: str | None = field(default_factory=lambda: os.environ.get("VIGIL_API_TOKEN") or None)
    sandbox: str = field(default_factory=lambda: os.environ.get("VIGIL_SANDBOX", "auto"))  # auto|gvisor|runc|off
    sandbox_image: str = field(default_factory=lambda: os.environ.get("VIGIL_SANDBOX_IMAGE", "vigil-sandbox:latest"))
    sandbox_timeout: int = field(default_factory=lambda: int(os.environ.get("VIGIL_SANDBOX_TIMEOUT", "150")))
    internal_scopes: list[str] = field(default_factory=lambda: _env_list("VIGIL_INTERNAL_SCOPES"))
    offline: bool = field(default_factory=lambda: _env_bool("VIGIL_OFFLINE"))
    max_artifact_mb: int = field(default_factory=lambda: int(os.environ.get("VIGIL_MAX_ARTIFACT_MB", "80")))
    max_unpacked_mb: int = field(default_factory=lambda: int(os.environ.get("VIGIL_MAX_UNPACKED_MB", "400")))
    max_files: int = 40_000
    max_analyze_bytes: int = 1_500_000  # larger source files get a cheaper scan
    http_timeout: float = 30.0
    max_concurrent_scans: int = field(default_factory=lambda: int(os.environ.get("VIGIL_MAX_CONCURRENT", "3")))
    max_dep_tree: int = 400
    max_project_deps: int = field(default_factory=lambda: int(os.environ.get("VIGIL_MAX_PROJECT_DEPS", "3000")))
    cors_origins: list[str] = field(default_factory=lambda: _env_list("VIGIL_CORS_ORIGINS"))

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "cache").mkdir(exist_ok=True)
        (self.data_dir / "sigstore").mkdir(exist_ok=True)


settings = Settings()
