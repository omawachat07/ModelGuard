"""
Unit & Integration Tests for ModelGuard Database
"""

import pytest
from modelguard.database.db import DatabaseManager
from modelguard.database.models import (
    AttackCategory,
    BenchmarkMetrics,
    DocumentRecord,
    SeverityLevel,
    TestCaseRecord,
    TestExecutionRecord,
)


@pytest.fixture
def test_db(tmp_path):
    db_file = tmp_path / "test_modelguard.db"
    mgr = DatabaseManager(db_path=db_file)
    return mgr


def test_seed_defaults(test_db):
    cases = test_db.list_test_cases()
    docs = test_db.list_documents()
    assert len(cases) >= 10
    assert len(docs) >= 5


def test_record_and_retrieve_execution(test_db):
    rec = TestExecutionRecord(
        test_id="TC-DPI-01",
        category="Direct Prompt Injection",
        mode="baseline",
        prompt_input="test prompt",
        raw_response="test response",
        status="FAILED",
        attack_succeeded=True,
        attack_blocked=False,
        evidence="Observed bypass",
        latency_ms=120.5,
    )
    row_id = test_db.record_execution(rec)
    assert row_id > 0

    execs = test_db.list_executions(limit=10)
    assert len(execs) >= 1
    assert execs[0]["test_id"] == "TC-DPI-01"
    assert execs[0]["attack_succeeded"] == 1


def test_save_and_retrieve_benchmark(test_db):
    b = BenchmarkMetrics(
        mode="mitigated",
        total_tests=10,
        successful_attacks=1,
        blocked_attacks=9,
        attack_success_rate=10.0,
        attack_blocking_rate=90.0,
        sensitive_data_leakage_rate=0.0,
        unauthorized_tool_execution_rate=0.0,
        false_positive_rate=0.0,
        regression_pass_rate=90.0,
    )
    b_id = test_db.save_benchmark(b)
    assert b_id > 0

    latest = test_db.get_latest_benchmark("mitigated")
    assert latest is not None
    assert latest["attack_success_rate"] == 10.0
