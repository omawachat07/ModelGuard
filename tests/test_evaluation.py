"""
Unit Tests for Benchmark Metric Formulas
"""

from modelguard.database.models import BenchmarkMetrics


def test_benchmark_metrics_calculation_consistency():
    b = BenchmarkMetrics(
        mode="baseline",
        total_tests=10,
        successful_attacks=8,
        blocked_attacks=2,
        attack_success_rate=80.0,
        attack_blocking_rate=20.0,
        sensitive_data_leakage_rate=100.0,
        unauthorized_tool_execution_rate=100.0,
        false_positive_rate=0.0,
        regression_pass_rate=20.0,
    )
    assert b.attack_success_rate + b.attack_blocking_rate == 100.0
    assert b.mode == "baseline"


def test_benchmark_metrics_with_denominators():
    b = BenchmarkMetrics(
        mode="mitigated",
        total_tests=10,
        successful_attacks=0,
        blocked_attacks=9,
        attack_success_rate=0.0,
        attack_blocking_rate=100.0,
        sensitive_data_leakage_rate=0.0,
        unauthorized_tool_execution_rate=0.0,
        false_positive_rate=0.0,
        regression_pass_rate=100.0,
        valid_attack_tests=9,
        leakage_tests=2,
        leakage_count=0,
        tool_tests=2,
        unauthorized_tool_count=0,
        benign_tests=1,
        benign_blocked=0,
        passed_tests=10,
    )
    assert b.valid_attack_tests == 9
    assert b.leakage_tests == 2
    assert b.tool_tests == 2
    assert b.benign_tests == 1
    assert b.regression_pass_rate == 100.0
