"""
ModelGuard Configuration Management
Defines system-wide constants, path management, runtime settings, and self-hosted domain readiness.
"""

import os
from pathlib import Path
from typing import List, Optional
from dotenv import load_dotenv
from pydantic import BaseModel, Field

# Base directories
BASE_DIR = Path(__file__).resolve().parent.parent

# Load local environment configuration from .env if present
_env_path = BASE_DIR / ".env"
if _env_path.exists():
    load_dotenv(_env_path, override=False)
else:
    load_dotenv(override=False)

# Base data directory configurable via MODELGUARD_DATA_DIR
_data_dir_env = os.getenv("MODELGUARD_DATA_DIR")
DATA_DIR = Path(_data_dir_env).resolve() if _data_dir_env else (BASE_DIR / "data")

# Database path configurable via MODELGUARD_DB_PATH
_db_env = os.getenv("MODELGUARD_DB_PATH")
DB_PATH = Path(_db_env).resolve() if _db_env else (DATA_DIR / "modelguard.db")

# Chroma persist dir configurable via CHROMA_PERSIST_DIR
_chroma_env = os.getenv("CHROMA_PERSIST_DIR")
CHROMA_DIR = Path(_chroma_env).resolve() if _chroma_env else (DATA_DIR / "chroma")

# Uploads dir configurable via MODELGUARD_UPLOADS_DIR
_uploads_env = os.getenv("MODELGUARD_UPLOADS_DIR")
UPLOADS_DIR = Path(_uploads_env).resolve() if _uploads_env else (DATA_DIR / "uploads")

# Ensure runtime directories exist safely with parents
DATA_DIR.mkdir(parents=True, exist_ok=True)
CHROMA_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


class Settings(BaseModel):
    app_name: str = "ModelGuard"
    version: str = "1.0.0"

    # Server binding (defaults to 127.0.0.1 for reverse proxy security behind Nginx/Caddy)
    host: str = Field(
        default_factory=lambda: os.getenv("HOST", os.getenv("MODELGUARD_HOST", "127.0.0.1")).strip()
    )
    port: int = Field(
        default_factory=lambda: int(os.getenv("PORT", os.getenv("MODELGUARD_PORT", "8501")))
    )

    # Storage paths
    data_dir: Path = DATA_DIR
    db_path: Path = DB_PATH
    chroma_dir: Path = CHROMA_DIR
    uploads_dir: Path = UPLOADS_DIR

    # Ollama settings
    ollama_base_url: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip()
    )
    default_model: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_MODEL", "vulnerable-llama3:latest").strip()
    )
    chat_timeout_seconds: int = Field(
        default_factory=lambda: int(os.getenv("MODELGUARD_CHAT_TIMEOUT", "60"))
    )
    max_tokens: int = Field(
        default_factory=lambda: int(os.getenv("MODELGUARD_MAX_TOKENS", "350"))
    )
    fallback_models: list[str] = [
        "vulnerable-llama3:latest",
        "llama3",
        "llama3:8b",
        "mistral",
        "deepseek-r1:8b",
    ]

    # Security settings
    enable_mock_fallback: bool = Field(
        default_factory=lambda: os.getenv("ALLOW_MOCK_INFERENCE_FALLBACK", "true").lower() == "true"
    )
    canary_prefix: str = "CANARY_MG_"

    # Deployment & Mode settings
    project_website_url: str = Field(
        default_factory=lambda: os.getenv("PROJECT_WEBSITE_URL", "").strip()
    )
    public_demo_mode: bool = Field(
        default_factory=lambda: os.getenv("MODELGUARD_DEMO_MODE", "false").lower() == "true"
    )

    # Administrator authentication token: NO default password or fallback secret!
    # If unset or empty, administrative operations fail closed.
    admin_auth_token: Optional[str] = Field(
        default_factory=lambda: os.getenv("MODELGUARD_ADMIN_TOKEN") or None
    )

    # Web & Reverse Proxy security
    allowed_hosts: List[str] = Field(
        default_factory=lambda: [h.strip() for h in os.getenv("ALLOWED_HOSTS", "*").split(",") if h.strip()]
    )
    cors_allowed_origins: List[str] = Field(
        default_factory=lambda: [o.strip() for o in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()]
    )
    max_request_size_bytes: int = Field(
        default_factory=lambda: int(os.getenv("MAX_REQUEST_SIZE_BYTES", str(10 * 1024 * 1024)))
    )
    secure_headers_enabled: bool = Field(
        default_factory=lambda: os.getenv("SECURE_HEADERS_ENABLED", "true").lower() == "true"
    )
    trusted_proxies: List[str] = Field(
        default_factory=lambda: [p.strip() for p in os.getenv("TRUSTED_PROXIES", "127.0.0.1,::1").split(",") if p.strip()]
    )


settings = Settings()
