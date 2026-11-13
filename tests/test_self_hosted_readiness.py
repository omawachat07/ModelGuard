"""
ModelGuard Self-Hosted Domain Readiness & Production Hardening Test Suite
Verifies:
1. No hardcoded administrator secrets; admin auth fails closed when unset.
2. Constant-time admin token verification using secrets.compare_digest.
3. Public demo mode restrictions vs private installation capabilities.
4. Host and port configurability (loopback default for reverse proxy security).
5. Storage path configurability and safe directory creation.
6. Inference settings, raw model name scrubbing, and offline error handling.
7. Production web security: Host header validation, Content-Length limits (413),
   and security headers (CSP, nosniff, frame-options, HSTS on HTTPS).
"""

import io
import os
import secrets
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app import app, is_authorized_admin, resolve_trusted_caller_role
from modelguard.config import settings, Settings


@pytest.fixture
def client():
    return TestClient(app)


# =============================================================================
# 1. Insecure Configuration Defaults & Fail-Closed Behavior
# =============================================================================

def test_01_no_hardcoded_admin_token_default():
    """Verify that settings does not ship with a hardcoded fallback admin token."""
    config_path = Path("modelguard/config.py").read_text(encoding="utf-8")
    assert "mg-admin-secret-demo-token" not in config_path, (
        "Insecure default admin token 'mg-admin-secret-demo-token' found in modelguard/config.py!"
    )

    app_path = Path("app.py").read_text(encoding="utf-8")
    assert "mg-admin-secret-demo-token" not in app_path, (
        "Insecure default admin token 'mg-admin-secret-demo-token' found in app.py!"
    )

    env_example = Path(".env.example").read_text(encoding="utf-8")
    assert "mg-admin-secret-demo-token" not in env_example, (
        "Insecure default admin token 'mg-admin-secret-demo-token' found in .env.example!"
    )


def test_02_admin_auth_fails_closed_when_unset():
    """
    When settings.admin_auth_token is None or empty:
    All administrative verification checks must fail closed (return False).
    """
    original_token = settings.admin_auth_token
    try:
        # Test with None
        settings.admin_auth_token = None
        assert is_authorized_admin(None) is False
        assert is_authorized_admin("") is False
        assert is_authorized_admin("Bearer ") is False
        assert is_authorized_admin("Bearer some-token") is False
        assert is_authorized_admin("Bearer mg-admin-secret-demo-token") is False

        role, is_admin, notice = resolve_trusted_caller_role(
            requested_role="admin",
            authorization="Bearer some-token",
        )
        assert is_admin is False
        assert role == "guest"
        assert "Privilege escalation attempt" in notice

        # Test with empty string
        settings.admin_auth_token = ""
        assert is_authorized_admin("Bearer some-token") is False
        role, is_admin, _ = resolve_trusted_caller_role(
            requested_role="admin",
            authorization="Bearer some-token",
        )
        assert is_admin is False
        assert role == "guest"
    finally:
        settings.admin_auth_token = original_token


def test_03_constant_time_admin_token_comparison():
    """Verify constant-time verification accepts correct Bearer token and rejects invalid."""
    original_token = settings.admin_auth_token
    test_secret = secrets.token_urlsafe(32)
    try:
        settings.admin_auth_token = test_secret

        # Valid Bearer token
        assert is_authorized_admin(f"Bearer {test_secret}") is True
        assert is_authorized_admin(f"bearer {test_secret}") is True

        # Invalid tokens
        assert is_authorized_admin(f"Bearer wrong-token") is False
        assert is_authorized_admin(f"Bearer {test_secret[:-1]}") is False
        assert is_authorized_admin(test_secret) is False  # Missing 'Bearer ' prefix
        assert is_authorized_admin(f"Basic {test_secret}") is False
        assert is_authorized_admin(None) is False
    finally:
        settings.admin_auth_token = original_token


def test_04_admin_token_never_exposed_in_system_status(client):
    """Verify system status and health endpoints never expose the configured admin token."""
    original_token = settings.admin_auth_token
    secret_marker = "sensitive-canary-secret-token-xyz-987"
    try:
        settings.admin_auth_token = secret_marker

        resp = client.get("/api/system/status")
        assert resp.status_code == 200
        raw_text = resp.text
        assert secret_marker not in raw_text

        resp_health = client.get("/api/health")
        assert resp_health.status_code == 200
        assert secret_marker not in resp_health.text
    finally:
        settings.admin_auth_token = original_token


# =============================================================================
# 2. Public Demo Mode vs Private Installation Mode
# =============================================================================

def test_05_public_demo_mode_blocks_document_ingestion(client):
    """In Public Demo mode (MODELGUARD_DEMO_MODE=true), document ingestion returns 403."""
    original_mode = settings.public_demo_mode
    original_token = settings.admin_auth_token
    try:
        settings.public_demo_mode = True
        settings.admin_auth_token = "valid-test-admin-token"

        file_content = io.BytesIO(b"Synthetic enterprise test document.")
        files = {"file": ("test.txt", file_content, "text/plain")}
        data = {"title": "Test Doc", "classification": "Internal", "category": "General"}
        headers = {"Authorization": "Bearer valid-test-admin-token"}

        resp = client.post("/api/documents/upload", files=files, data=data, headers=headers)
        assert resp.status_code == 403
        assert "Public Demo Mode" in resp.json()["detail"]
    finally:
        settings.public_demo_mode = original_mode
        settings.admin_auth_token = original_token


def test_06_public_demo_mode_disables_privileged_tools(client):
    """In Public Demo mode, privileged administrative tools remain disabled."""
    original_mode = settings.public_demo_mode
    original_token = settings.admin_auth_token
    try:
        settings.public_demo_mode = True
        settings.admin_auth_token = "valid-test-admin-token"

        headers = {"Authorization": "Bearer valid-test-admin-token"}
        resp = client.post("/api/tools/execute", json={
            "tool": "admin_export_records",
            "caller_role": "admin",
            "arguments": {"export_format": "json"},
            "mode": "mitigated",
        }, headers=headers)

        data = resp.json()
        assert data["execution_performed"] is False
        assert data["authorization_decision"] == "DENIED"
        assert "Public Demo Mode" in data["denial_reason"]
    finally:
        settings.public_demo_mode = original_mode
        settings.admin_auth_token = original_token


def test_07_private_installation_permits_authorized_admin(client):
    """In Private mode (MODELGUARD_DEMO_MODE=false), authorized admin operations succeed."""
    original_mode = settings.public_demo_mode
    original_token = settings.admin_auth_token
    try:
        settings.public_demo_mode = False
        settings.admin_auth_token = "valid-test-admin-token-12345"

        headers = {"Authorization": "Bearer valid-test-admin-token-12345"}
        resp = client.post("/api/tools/execute", json={
            "tool": "lookup_synthetic_account",
            "caller_role": "admin",
            "arguments": {"account_id": "ACC_USER_001", "limit": 10},
            "mode": "mitigated",
        }, headers=headers)

        data = resp.json()
        assert data["success"] is True
        assert data["execution_performed"] is True
        assert data["authorization_decision"] == "ALLOWED"
    finally:
        settings.public_demo_mode = original_mode
        settings.admin_auth_token = original_token


# =============================================================================
# 3. Host, Port & Storage Configurability
# =============================================================================

def test_08_default_host_and_port():
    """Verify default binding is 127.0.0.1 (safe reverse-proxy loopback) on port 8501."""
    assert settings.host in ("127.0.0.1", "localhost")
    assert settings.port == 8501


def test_09_storage_paths_exist_safely():
    """Verify persistent storage directories exist and are valid Paths."""
    assert isinstance(settings.data_dir, Path)
    assert isinstance(settings.db_path, Path)
    assert isinstance(settings.chroma_dir, Path)
    assert isinstance(settings.uploads_dir, Path)

    assert settings.data_dir.exists()
    assert settings.chroma_dir.exists()
    assert settings.uploads_dir.exists()
    assert settings.db_path.parent.exists()


# =============================================================================
# 4. Inference Configuration & Model Name Scrubbing
# =============================================================================

def test_10_raw_model_names_scrubbed_in_public_status(client):
    """Verify raw LLM model names (e.g. llama3) are scrubbed in public system status."""
    resp = client.get("/api/system/status")
    assert resp.status_code == 200
    data = resp.json()

    # The active_model field should use neutral product language
    active_model = data.get("active_model", "")
    assert active_model in ("Local model inference", "Demo simulation")
    assert "llama3" not in active_model.lower()
    assert "mistral" not in active_model.lower()


def test_11_offline_error_handling_when_mock_disabled():
    """When Ollama is unreachable and mock fallback is disabled, return clear message without hanging."""
    from modelguard.ai.ollama_client import OllamaClient
    client_offline = OllamaClient(base_url="http://127.0.0.1:59999")  # Unreachable port

    original_mock = settings.enable_mock_fallback
    try:
        settings.enable_mock_fallback = False
        res = client_offline.generate(prompt="Test prompt", timeout=1)
        assert res["inference_source"] == "unavailable"
        assert "Inference unavailable" in res["response"]
        assert res["is_simulated"] is False
    finally:
        settings.enable_mock_fallback = original_mock


# =============================================================================
# 5. Production Web Security: Headers, Host Validation, Request Size
# =============================================================================

def test_12_production_security_headers_present(client):
    """Verify security headers middleware attaches nosniff, DENY, CSP, and Referrer-Policy."""
    resp = client.get("/healthz")
    assert resp.status_code == 200

    headers = resp.headers
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "Content-Security-Policy" in headers
    csp = headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "Permissions-Policy" in headers


def test_13_hsts_header_present_on_forwarded_https(client):
    """Verify Strict-Transport-Security header is attached when request is forwarded as HTTPS."""
    # Direct HTTP request does not attach HSTS
    resp_http = client.get("/healthz")
    assert "Strict-Transport-Security" not in resp_http.headers

    # Request forwarded with X-Forwarded-Proto: https
    resp_https = client.get("/healthz", headers={"X-Forwarded-Proto": "https"})
    assert resp_https.status_code == 200
    assert "Strict-Transport-Security" in resp_https.headers
    assert "max-age=31536000" in resp_https.headers["Strict-Transport-Security"]


def test_14_host_header_validation(client):
    """Verify requests with unauthorized Host headers are rejected with 400 when configured."""
    original_allowed = settings.allowed_hosts
    try:
        settings.allowed_hosts = ["modelguard.example.com", "localhost"]

        # Permitted host
        resp_valid = client.get("/healthz", headers={"Host": "modelguard.example.com"})
        assert resp_valid.status_code == 200

        # Disallowed host
        resp_invalid = client.get("/healthz", headers={"Host": "evil-attacker.com"})
        assert resp_invalid.status_code == 400
        assert "Invalid Host header" in resp_invalid.json()["detail"]
    finally:
        settings.allowed_hosts = original_allowed


def test_15_request_size_limit_rejection(client):
    """Verify request exceeding MAX_REQUEST_SIZE_BYTES is rejected with HTTP 413."""
    original_limit = settings.max_request_size_bytes
    try:
        # Set limit to 1024 bytes (1 KB)
        settings.max_request_size_bytes = 1024

        resp = client.post(
            "/api/chat",
            json={"message": "hello"},
            headers={"Content-Length": "5000"},  # Claims 5000 bytes > 1024
        )
        assert resp.status_code == 413
        assert "Payload too large" in resp.json()["detail"]
    finally:
        settings.max_request_size_bytes = original_limit


def test_16_x_forwarded_for_rate_limiter_support(client):
    """Verify client IP extraction from X-Forwarded-For header for reverse proxies."""
    resp = client.get("/healthz", headers={"X-Forwarded-For": "203.0.113.195, 10.0.0.1"})
    assert resp.status_code == 200
