"""Configuration and local data paths for ModelGuard."""
import os
from pathlib import Path
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("MODELGUARD_DATA_DIR", str(BASE_DIR / "data")))
CHROMA_DIR = Path(os.getenv("CHROMA_PERSIST_DIR", str(DATA_DIR / "chroma")))
UPLOADS_DIR = DATA_DIR / "uploads"
DATA_DIR.mkdir(parents=True, exist_ok=True)
CHROMA_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

class Settings(BaseModel):
    app_name: str = "ModelGuard"
    version: str = "2.0.0"
    db_path: Path = Field(default_factory=lambda: Path(os.getenv("MODELGUARD_DB_PATH", str(DATA_DIR / "modelguard.db"))))
    chroma_dir: Path = CHROMA_DIR
    uploads_dir: Path = UPLOADS_DIR
    ollama_base_url: str = Field(default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"))
    default_model: str = Field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "llama3.2:3b"))
    fallback_models: list[str] = ["llama3.2:3b", "qwen2.5:3b"]
    enable_mock_fallback: bool = Field(default_factory=lambda: os.getenv("ALLOW_MOCK_INFERENCE_FALLBACK", "true").lower() == "true")
    canary_prefix: str = "CANARY_MG_"

settings = Settings()
