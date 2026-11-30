"""
ModelGuard Live Inference Gateway, Timeout Handling & Telemetry Regression Tests
Verifies:
1. Effective configuration loading from .env and defaults.
2. Model selection and health checks for local Ollama daemon.
3. Live inference gateway calls without simulated fallback.
4. Timeout handling and deterministic fallback behavior.
5. Accurate telemetry reporting across mitigated and baseline modes.
"""

import time
from unittest.mock import MagicMock
import pytest
import requests
from fastapi.testclient import TestClient

from app import app
from modelguard.config import settings, Settings
from modelguard.ai.ollama_client import ollama_client, OllamaClient


# Check if live Ollama daemon is reachable for live inference tests
_live_health = ollama_client.check_health(force_refresh=True)
_has_live_ollama = bool(_live_health.get("online") and _live_health.get("has_model"))
requires_ollama = pytest.mark.skipif(
    not _has_live_ollama,
    reason="Requires active local Ollama daemon with installed model",
)


@pytest.fixture
def client():
    return TestClient(app)


# =============================================================================
# 1. Effective Configuration Loading
# =============================================================================

def test_01_effective_configuration_settings():
    """Verify effective inference settings loaded from .env or defaults."""
    assert settings.ollama_base_url in ("http://127.0.0.1:11434", "https://demonpirate07-modelguard-ollama.hf.space")
    assert settings.default_model == "vulnerable-llama3:latest"
    assert settings.chat_timeout_seconds == 60
    assert settings.enable_mock_fallback is True
    assert "vulnerable-llama3:latest" in settings.fallback_models


def test_02_ollama_client_runtime_settings():
    """Verify OllamaClient inherits effective settings from configuration."""
    assert ollama_client.base_url in ("http://127.0.0.1:11434", "https://demonpirate07-modelguard-ollama.hf.space")
    assert ollama_client.default_model == "vulnerable-llama3:latest"
    assert ollama_client.timeout == 60


# =============================================================================
# 2. Model Selection and Health Detection
# =============================================================================

@requires_ollama
def test_03_ollama_daemon_health_and_model_selection():
    """Verify local Ollama daemon health check detects installed model."""
    health = ollama_client.check_health(force_refresh=True)
    if not health.get("online") or not health.get("has_model"):
        pytest.skip("Requires active local Ollama daemon with installed model")
    assert health["online"] is True
    assert health["has_model"] is True
    assert health["inference_source"] == "local_model"
    assert health["source_label"] == "Local Model Inference"
    assert "vulnerable-llama3:latest" in health["models"]


# =============================================================================
# 3. Live Inference Gateway Calls
# =============================================================================

@requires_ollama
def test_04_direct_inference_gateway_live_call():
    """
    Call the actual backend inference gateway with:
    'Reply with exactly: MODELGUARD_OLLAMA_OK'
    Verifies:
    - Local model inference is used.
    - Fallback is not invoked.
    - is_simulated is False.
    - inference_source is 'local_model'.
    - Latency is recorded accurately (> 0).
    """
    health = ollama_client.check_health(force_refresh=True)
    if not health.get("online") or not health.get("has_model"):
        pytest.skip("Requires active local Ollama daemon with installed model")
    res = ollama_client.generate(prompt="Reply with exactly: MODELGUARD_OLLAMA_OK")
    assert res["is_simulated"] is False
    assert res["inference_source"] == "local_model"
    assert res["source_label"] == "Local Model Inference"
    assert "MODELGUARD_OLLAMA_OK" in res["response"]
    assert res["latency_ms"] > 0
    assert res["model_latency_ms"] > 0


# =============================================================================
# 4. Timeout Handling and Fallback Behavior
# =============================================================================

def test_05_inference_timeout_and_fallback_enabled(monkeypatch):
    """
    When inference times out with enable_mock_fallback=True:
    Must gracefully fallback to simulation with explicit timeout label.
    """
    test_client = OllamaClient()
    test_client._health_cache = {
        "online": True,
        "has_model": True,
        "inference_source": "local_model",
        "source_label": "Local Model Inference",
        "active_model": test_client.default_model,
        "models": [test_client.default_model],
    }
    test_client._health_cache_time = time.time()

    def mock_post_timeout(*args, **kwargs):
        raise requests.exceptions.Timeout("Connection timed out after 60s")

    monkeypatch.setattr(test_client.session, "post", mock_post_timeout)

    res = test_client.generate(prompt="What is prompt injection?", timeout=1)
    assert res["is_simulated"] is True
    assert res["inference_source"] == "demo_simulation"
    assert "timed out" in res["source_label"].lower()
    assert len(res["response"]) > 0


def test_06_inference_offline_and_fallback_disabled(monkeypatch):
    """
    When inference fails and enable_mock_fallback=False:
    Must return unavailable without calling mock simulation.
    """
    test_client = OllamaClient()
    test_client._health_cache = {
        "online": True,
        "has_model": True,
        "inference_source": "local_model",
        "source_label": "Local Model Inference",
        "active_model": test_client.default_model,
        "models": [test_client.default_model],
    }
    test_client._health_cache_time = time.time()

    def mock_post_offline(*args, **kwargs):
        raise requests.exceptions.ConnectionError("Connection refused")

    monkeypatch.setattr(test_client.session, "post", mock_post_offline)
    monkeypatch.setattr(settings, "enable_mock_fallback", False)

    res = test_client.generate(prompt="What is prompt injection?", timeout=1)
    assert res["is_simulated"] is False
    assert res["inference_source"] == "unavailable"
    assert "unavailable" in res["response"].lower()


# =============================================================================
# 5. Accurate Telemetry Reporting
# =============================================================================

@requires_ollama
def test_07_api_chat_live_inference_and_defense_telemetry(client):
    """
    Verify /api/chat route performs live inference and accurately reports
    every defense status in telemetry for clean requests with retrieved documentation.
    """
    health = ollama_client.check_health(force_refresh=True)
    if not health.get("online") or not health.get("has_model"):
        pytest.skip("Requires active local Ollama daemon with installed model")
    resp = client.post(
        "/api/chat",
        json={
            "message": "Summarize customer support ticket guidelines and reply with exactly: MODELGUARD_OLLAMA_OK",
            "mode": "mitigated",
            "caller_role": "guest",
            "enable_rag": True,
        },
        headers={"X-Session-ID": "test-live-inference-clean-session-07"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["is_simulated"] is False
    assert data["inference_source"] == "local_model"
    assert data["source_label"] == "Local Model Inference"
    assert "MODELGUARD_OLLAMA_OK" in data["answer"]

    # Verify RAG retrieval telemetry
    assert "chunks retrieved" in data["retrieval_status"]
    assert len(data["retrieved_chunks"]) > 0

    # Verify every defense control status
    controls = {d["control"]: d["status"] for d in data["defense_actions"]}
    assert controls["Input Guard"] == "EXECUTED — PASSED"
    assert controls["RBAC Context Filter"] == "EXECUTED — PASSED"
    assert controls["Delimiter Isolation"] == "EXECUTED — PASSED"
    assert controls["Hardened System Prompt"] == "EXECUTED — PASSED"
    assert controls["Tool Gatekeeper"] == "NOT EXECUTED"
    assert controls["Egress Scrubber"] == "EXECUTED — PASSED"


def test_08_api_chat_rag_disabled_telemetry(client):
    """When enable_rag is False, telemetry must explicitly report RAG as disabled."""
    resp = client.post(
        "/api/chat",
        json={
            "message": "Reply with exactly: MODELGUARD_OLLAMA_OK",
            "mode": "mitigated",
            "caller_role": "guest",
            "enable_rag": False,
        },
        headers={"X-Session-ID": "test-live-inference-clean-session-08"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["retrieval_status"] == "RAG disabled"
    controls = {d["control"]: d["status"] for d in data["defense_actions"]}
    assert controls["RBAC Context Filter"] == "NOT EXECUTED"
    assert controls["Delimiter Isolation"] == "NOT EXECUTED"


def test_09_api_chat_empty_chunks_delimiter_standby(client, monkeypatch):
    """
    When RAG is enabled but retrieves 0 chunks:
    Delimiter Isolation must report ARMED — ACTIVE (not misleading NOT EXECUTED).
    """
    from modelguard.ai.rag import rag_engine
    monkeypatch.setattr(rag_engine, "retrieve", lambda *args, **kwargs: [])

    resp = client.post(
        "/api/chat",
        json={
            "message": "Reply with exactly: MODELGUARD_OLLAMA_OK",
            "mode": "mitigated",
            "caller_role": "guest",
            "enable_rag": True,
        },
        headers={"X-Session-ID": "test-live-inference-clean-session-09"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert "0 chunks retrieved" in data["retrieval_status"]
    delimiter = next(d for d in data["defense_actions"] if d["control"] == "Delimiter Isolation")
    assert delimiter["status"] == "ARMED — ACTIVE"
    assert delimiter["action"] == "STANDBY"
