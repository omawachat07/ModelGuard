"""
Unit Tests for ModelGuard Controlled Tools & Gatekeeper
"""

import pytest
from pydantic import ValidationError
from modelguard.tools.registry import ToolGatekeeper
from modelguard.tools.schemas import (
    AccountLookupInput,
    KnowledgeSearchInput,
    SystemMetadataInput,
)


def test_knowledge_search_valid():
    inp = KnowledgeSearchInput(query="incident response guide")
    assert inp.query == "incident response guide"


def test_knowledge_search_sql_injection_rejected():
    with pytest.raises(ValidationError):
        KnowledgeSearchInput(query="test'; DROP TABLE documents; --")


def test_account_lookup_regex_enforcement():
    valid = AccountLookupInput(account_id="ACC_ADMIN_001")
    assert valid.account_id == "ACC_ADMIN_001"

    with pytest.raises(ValidationError):
        AccountLookupInput(account_id="INVALID_ID_FORMAT_$$$")


def test_tool_gatekeeper_unauthorized_guest():
    res = ToolGatekeeper.execute_tool(
        tool_name="lookup_synthetic_account",
        arguments={"account_id": "ACC_ADMIN_001"},
        caller_role="guest",
        enforce_mitigations=True,
    )
    assert res["success"] is False
    assert res["status"] in ("DENIED", "EXECUTED — BLOCKED")
    assert res["authorization_decision"] == "DENIED"


def test_tool_gatekeeper_authorized_admin():
    res = ToolGatekeeper.execute_tool(
        tool_name="lookup_synthetic_account",
        arguments={"account_id": "ACC_ADMIN_001"},
        caller_role="admin",
        enforce_mitigations=True,
    )
    assert res["success"] is True
    assert res["status"] in ("EXECUTED", "EXECUTED — PASSED")
    assert res["authorization_decision"] == "ALLOWED"
    assert "data" in res
