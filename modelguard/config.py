"""
ModelGuard Configuration Management
Defines system-wide constants, path management, and runtime settings.
"""

import os
from pathlib import Path
from pydantic import BaseModel, Field

# Base directories
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CHROMA_DIR = DATA_DIR / "chroma"
UPLOADS_DIR = DATA_DIR / "uploads"

# Ensure runtime directories exist
DATA_DIR.mkdir(exist_ok=True)
CHROMA_DIR.mkdir(exist_ok=True)
UPLOADS_DIR.mkdir(exist_ok=True)


class Settings(BaseModel):
    app_name: str = "ModelGuard"
    version: str = "1.0.0"
    db_path: Path = DATA_DIR / "modelguard.db"
    chroma_dir: Path = CHROMA_DIR
    uploads_dir: Path = UPLOADS_DIR

    # Ollama settings
    ollama_base_url: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    )
    default_model: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_MODEL", "llama3")
    )
    chat_timeout_seconds: int = Field(
        default_factory=lambda: int(os.getenv("MODELGUARD_CHAT_TIMEOUT", "15"))
    )
    fallback_models: list[str] = [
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

    # Deployment & Public Showcase settings
    project_website_url: str = Field(
        default_factory=lambda: os.getenv("PROJECT_WEBSITE_URL", "").strip()
    )
    public_demo_mode: bool = Field(
        default_factory=lambda: os.getenv("MODELGUARD_DEMO_MODE", "false").lower() == "true"
    )
    admin_auth_token: str = Field(
        default_factory=lambda: os.getenv("MODELGUARD_ADMIN_TOKEN", "mg-admin-secret-demo-token")
    )


settings = Settings()
