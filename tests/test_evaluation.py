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
