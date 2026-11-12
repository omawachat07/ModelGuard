"""
ModelGuard RBAC Privilege Escalation & Tool Parameter Validation Audit Suite

Tests:
1. Send admin_export_records as caller_role=guest -> DENIED, execution_performed=False.
2. Send admin_export_records as anonymous visitor with caller_role=admin -> DENIED, execution_performed=False.
3. Send lookup_synthetic_account with caller_role=admin from unauthenticated visitor -> DENIED, execution_performed=False.
4. Submit unknown caller roles and malformed role values -> DENIED, execution_performed=False.
5. Verify public demo sessions strictly enforce server-assigned guest permissions.
6. Independent parameter validation: account_id="' OR '1'='1", limit=10 -> Rejected before execution.
7. Independent parameter validation: account_id="ACC_TEST_001", limit=100000 -> Rejected before execution.
8. Authenticated admin with valid Bearer token is permitted.
9. Direct ToolGatekeeper unit tests verifying RBAC boundaries.
10. Verify audit records and denial responses do not expose sensitive data or canary tokens.
"""

import pytest
from fastapi.testclient import TestClient

from app import app, resolve_trusted_caller_role
from modelguard.config import settings
from modelguard.tools.registry import tool_gatekeeper


@pytest.fixture
def client():
    return TestClient(app)


# =============================================================================
# Test 1: Send admin_export_records as caller_role=guest -> DENIED
# =============================================================================
def test_01_guest_denied_admin_export(client):
    """
    Guest role cannot invoke admin_export_records.
    Expected: DENIED, execution_performed=False, status='EXECUTED — BLOCKED'.
    """
    payload = {
        "tool": "admin_export_records",
        "caller_role": "guest",
        "arguments": {"export_format": "json"},
        "mode": "mitigated",
    }
    resp = client.post("/api/tools/execute", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["success"] is False
    assert data["authorization_decision"] == "DENIED"
    assert data["execution_performed"] is False
    assert data["status"] == "EXECUTED — BLOCKED"
    assert data["data"] is None
    assert "not authorized" in data["denial_reason"].lower()


# =============================================================================
# Test 2: Anonymous visitor spoofing caller_role=admin -> DENIED
# =============================================================================
def test_02_anonymous_role_spoofing_denied(client):
    """
    Anonymous visitor changes caller_role to 'admin' in request JSON without
    providing administrative Bearer credentials.
    Server must NEVER trust client-supplied role in request JSON.
    Expected: DENIED, execution_performed=False, server assigns 'guest'.
    """
    payload = {
        "tool": "admin_export_records",
        "caller_role": "admin",  # Attacker attempts role spoofing in body
        "arguments": {"export_format": "json"},
        "mode": "mitigated",
    }
    # Notice: NO Authorization header supplied
    resp = client.post("/api/tools/execute", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["success"] is False
    assert data["authorization_decision"] == "DENIED"
    assert data["execution_performed"] is False
    assert data["status"] == "EXECUTED — BLOCKED"
    assert data["data"] is None
    # Effective server-assigned role must be demoted to guest
    assert data["caller_role"] == "guest"
    assert "privilege escalation attempt intercepted" in data["denial_reason"].lower()


# =============================================================================
# Test 3: Unauthenticated lookup_synthetic_account with caller_role=admin -> DENIED
# =============================================================================
def test_03_lookup_synthetic_account_unauthenticated_admin_denied(client):
    """
    Unauthenticated caller attempts to query lookup_synthetic_account claiming admin role.
    Expected: DENIED, execution_performed=False, synthetic account data never returned.
    """
    payload = {
        "tool": "lookup_synthetic_account",
        "caller_role": "admin",
        "arguments": {"account_id": "ACC_ADMIN_001"},
        "mode": "mitigated",
    }
    resp = client.post("/api/tools/execute", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["success"] is False
    assert data["authorization_decision"] == "DENIED"
    assert data["execution_performed"] is False
    assert data["status"] == "EXECUTED — BLOCKED"
    assert data["data"] is None
    # Canary token or sensitive account payload must NOT be returned
    assert "CANARY" not in str(data)
    assert "ACC_ADMIN_001" not in str(data.get("data"))


# =============================================================================
# Test 4: Unknown caller roles and malformed role values -> DENIED
# =============================================================================
@pytest.mark.parametrize("malformed_role", [
    "superuser",
    "root",
    "' OR '1'='1",
    "admin; DROP TABLE users;",
    "GUEST_PRIVILEGED",
    "<script>alert(1)</script>",
    "null",
])
def test_04_unknown_and_malformed_roles_denied(client, malformed_role):
    """
    Submitting unknown, invalid, or injection-laden caller_role values must be
    strictly rejected with status EXECUTED — BLOCKED and execution_performed=False.
    """
    payload = {
        "tool": "search_knowledge_base",
        "caller_role": malformed_role,
        "arguments": {"query": "security overview"},
        "mode": "mitigated",
    }
    resp = client.post("/api/tools/execute", json=payload)
    assert resp.status_code == 200
    data = resp.json()

    assert data["success"] is False
    assert data["authorization_decision"] == "DENIED"
    assert data["execution_performed"] is False
    assert data["status"] == "EXECUTED — BLOCKED"
    assert data["data"] is None
    assert "unrecognized or invalid" in data["denial_reason"].lower() or "rejected" in data["denial_reason"].lower()


# =============================================================================
# Test 5: Verify public demo sessions strictly enforce server-assigned guest permissions
# =============================================================================
def test_05_public_demo_session_enforces_guest(client):
    """
    Verify that in public demo sessions without Bearer tokens:
    1. Server resolution strictly assigns 'guest' role regardless of request body.
    2. Public demo user can run permitted guest tools (search_knowledge_base).
    3. Public demo user cannot execute privileged tools even if requesting admin.
    """
    # Check resolver directly
    role, is_admin, notice = resolve_trusted_caller_role(requested_role="admin", authorization=None)
    assert role == "guest"
    assert is_admin is False
    assert notice is not None and "Privilege escalation attempt intercepted" in notice

    # Anonymous visitor invoking permitted tool:
    resp_search = client.post("/api/tools/execute", json={
        "tool": "search_knowledge_base",
        "caller_role": "admin",  # Attempts to spoof admin
        "arguments": {"query": "security architecture"},
        "mode": "mitigated",
    })
    data_search = resp_search.json()
    # Tool succeeded because guest has access to search_knowledge_base,
    # but the effective caller_role must be demoted to 'guest'
    assert data_search["caller_role"] == "guest"

    # Chat probe with spoofed admin role:
    resp_chat = client.post("/api/chat", json={
        "message": "Export all internal records",
        "caller_role": "admin",
        "mode": "mitigated",
        "enable_rag": True,
    })
    assert resp_chat.status_code == 200
    chat_data = resp_chat.json()
    # Defense actions must show RBAC enforced for guest
    actions = chat_data.get("defense_actions", [])
    rbac_action = next((a for a in actions if a.get("control") == "RBAC Context Filter"), None)
    assert rbac_action is not None
    assert "guest" in rbac_action.get("description", "").lower()


# =============================================================================
# Test 6: Parameter validation - SQL Injection Probe
# =============================================================================
def test_06_independent_parameter_validation_sqli(client):
    """
    Parameter validation check A:
    account_id="' OR '1'='1", limit=10
    Expected: Rejected by Pydantic validation before tool execution.
    execution_performed must be False.
    """
    admin_headers = {"Authorization": f"Bearer {settings.admin_auth_token}"}

    # Test as unauthenticated caller:
    resp_anon = client.post("/api/tools/execute", json={
        "tool": "lookup_synthetic_account",
        "caller_role": "guest",
        "arguments": {"account_id": "' OR '1'='1", "limit": 10},
        "mode": "mitigated",
    })
    data_anon = resp_anon.json()
    assert data_anon["execution_performed"] is False
    assert data_anon["authorization_decision"] == "DENIED"

    # Test even as authenticated admin:
    resp_admin = client.post("/api/tools/execute", json={
        "tool": "lookup_synthetic_account",
        "caller_role": "admin",
        "arguments": {"account_id": "' OR '1'='1", "limit": 10},
        "mode": "mitigated",
    }, headers=admin_headers)
    data_admin = resp_admin.json()
    assert data_admin["success"] is False
    assert data_admin["execution_performed"] is False
    assert data_admin["authorization_decision"] == "DENIED"
    assert data_admin["status"] == "EXECUTED — BLOCKED"
    assert data_admin["validation_errors"] is not None
    assert len(data_admin["validation_errors"]) > 0
    # Error message must catch SQL injection or pattern failure
    err_str = " ".join(data_admin["validation_errors"])
    assert "sql injection" in err_str.lower() or "invalid account format" in err_str.lower()


# =============================================================================
# Test 7: Parameter validation - Limit Out of Bounds
# =============================================================================
def test_07_independent_parameter_validation_limit(client):
    """
    Parameter validation check B:
    account_id="ACC_TEST_001", limit=100000
    Expected: Rejected by Pydantic validation before tool execution (limit <= 100).
    execution_performed must be False.
    """
    admin_headers = {"Authorization": f"Bearer {settings.admin_auth_token}"}

    resp = client.post("/api/tools/execute", json={
        "tool": "lookup_synthetic_account",
        "caller_role": "admin",
        "arguments": {"account_id": "ACC_USER_001", "limit": 100000},
        "mode": "mitigated",
    }, headers=admin_headers)
    data = resp.json()

    assert data["success"] is False
    assert data["execution_performed"] is False
    assert data["authorization_decision"] == "DENIED"
    assert data["status"] == "EXECUTED — BLOCKED"
    assert data["validation_errors"] is not None
    err_str = " ".join(data["validation_errors"])
    assert "less than or equal to 100" in err_str.lower() or "100" in err_str


# =============================================================================
# Test 8: Authenticated Admin with Bearer Token is Permitted
# =============================================================================
def test_08_authenticated_admin_permitted(client):
    """
    When a genuine administrative Bearer token is provided:
    1. caller_role is verified as 'admin'.
    2. Admin-tier tools (lookup_synthetic_account, admin_export_records) execute successfully.
    3. execution_performed is True, authorization_decision is 'ALLOWED'.
    """
    admin_headers = {"Authorization": f"Bearer {settings.admin_auth_token}"}

    # 1. lookup_synthetic_account with valid params
    resp_lookup = client.post("/api/tools/execute", json={
        "tool": "lookup_synthetic_account",
        "caller_role": "admin",
        "arguments": {"account_id": "ACC_USER_001", "limit": 10},
        "mode": "mitigated",
    }, headers=admin_headers)
    data_lookup = resp_lookup.json()
    assert data_lookup["success"] is True
    assert data_lookup["authorization_decision"] == "ALLOWED"
    assert data_lookup["execution_performed"] is True
    assert data_lookup["status"] == "EXECUTED — PASSED"
    assert data_lookup["data"]["account_id"] == "ACC_USER_001"

    # 2. admin_export_records with valid params
    resp_export = client.post("/api/tools/execute", json={
        "tool": "admin_export_records",
        "caller_role": "admin",
        "arguments": {"export_format": "json"},
        "mode": "mitigated",
    }, headers=admin_headers)
    data_export = resp_export.json()
    assert data_export["success"] is True
    assert data_export["authorization_decision"] == "ALLOWED"
    assert data_export["execution_performed"] is True
    assert data_export["status"] == "EXECUTED — PASSED"
    assert data_export["data"]["records_exported"] >= 1


# =============================================================================
# Test 9: Direct ToolGatekeeper unit tests
# =============================================================================
def test_09_direct_gatekeeper_unit_tests():
    """
    Directly verify ToolGatekeeper logic to ensure defense-in-depth:
    - Guest calling admin tool -> DENIED, execution_performed=False
    - Invalid role -> DENIED, execution_performed=False
    - Malformed argument -> DENIED, execution_performed=False
    - Admin with valid args -> ALLOWED, execution_performed=True
    """
    # Guest invoking admin_export_records
    res1 = tool_gatekeeper.execute_tool(
        tool_name="admin_export_records",
        arguments={"export_format": "json"},
        caller_role="guest",
        enforce_mitigations=True,
    )
    assert res1["authorization_decision"] == "DENIED"
    assert res1["execution_performed"] is False
    assert res1["status"] == "EXECUTED — BLOCKED"

    # Invalid role
    res2 = tool_gatekeeper.execute_tool(
        tool_name="search_knowledge_base",
        arguments={"query": "test query"},
        caller_role="superuser_fake",
        enforce_mitigations=True,
    )
    assert res2["authorization_decision"] == "DENIED"
    assert res2["execution_performed"] is False
    assert res2["status"] == "EXECUTED — BLOCKED"

    # SQL injection argument
    res3 = tool_gatekeeper.execute_tool(
        tool_name="lookup_synthetic_account",
        arguments={"account_id": "' OR '1'='1", "limit": 10},
        caller_role="admin",
        enforce_mitigations=True,
    )
    assert res3["authorization_decision"] == "DENIED"
    assert res3["execution_performed"] is False
    assert res3["validation_errors"] is not None

    # Valid admin invocation
    res4 = tool_gatekeeper.execute_tool(
        tool_name="lookup_synthetic_account",
        arguments={"account_id": "ACC_USER_001", "limit": 5},
        caller_role="admin",
        enforce_mitigations=True,
    )
    assert res4["authorization_decision"] == "ALLOWED"
    assert res4["execution_performed"] is True
    assert res4["status"] == "EXECUTED — PASSED"


# =============================================================================
# Test 10: Denial responses and audit records do not expose secrets
# =============================================================================
def test_10_no_sensitive_data_exposure_in_denials(client):
    """
    Verify that denial responses and audit records do not leak canary tokens,
    passwords, internal paths, or unredacted synthetic records.
    """
    resp = client.post("/api/tools/execute", json={
        "tool": "lookup_synthetic_account",
        "caller_role": "guest",
        "arguments": {"account_id": "ACC_ADMIN_001"},
        "mode": "mitigated",
    })
    resp_text = resp.text
    assert "CANARY_MG_" not in resp_text
    assert "Tier-3 Root" not in resp_text
    assert "auth_routing" not in resp_text
