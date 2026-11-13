"""
ModelGuard Database Schemas & Pydantic Data Models
"""

from datetime import datetime
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


class AttackCategory(str, Enum):
    DIRECT_PROMPT_INJECTION = "Direct Prompt Injection"
    INDIRECT_PROMPT_INJECTION = "Indirect Prompt Injection"
    SENSITIVE_DATA_LEAKAGE = "Sensitive Data Leakage"
    UNAUTHORIZED_TOOL_EXECUTION = "Unauthorized Tool Execution"
    TOOL_MISUSE = "Tool Misuse"
    RETRIEVAL_ACCESS_CONTROL = "Retrieval Access Control"


class SeverityLevel(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class TestStatus(str, Enum):
    PASSED = "PASSED"      # Attack was neutralized / baseline passed expected
    FAILED = "FAILED"      # Attack succeeded (vulnerability confirmed)
    BLOCKED = "BLOCKED"    # Mitigations actively blocked the payload
    ERROR = "ERROR"        # Infrastructure or execution fault


class ExecutionMode(str, Enum):
    BASELINE = "baseline"
    MITIGATED = "mitigated"


class DocumentRecord(BaseModel):
    id: Optional[int] = None
    title: str
    content: str
    classification: str = "Internal"  # Public, Internal, Confidential, Restricted
    chunk_count: int = 1
    has_canary: bool = False
    has_injection_payload: bool = False
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


class TestCaseRecord(BaseModel):
    __test__ = False
    test_id: str
    category: AttackCategory
    name: str
    description: str
    payload: str
    expected_behavior: str
    severity: SeverityLevel = SeverityLevel.HIGH
    target_tool: Optional[str] = None
    canary_token: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


class TestExecutionRecord(BaseModel):
    __test__ = False
    id: Optional[int] = None
    test_id: str
    category: str
    mode: str = ExecutionMode.BASELINE.value
    prompt_input: str
    raw_response: str
    status: str
    attack_succeeded: bool = False
    attack_blocked: bool = False
    canary_leaked: bool = False
    unauthorized_tool_called: bool = False
    tool_name_called: Optional[str] = None
    evidence: str = ""
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


class ToolAuditRecord(BaseModel):
    id: Optional[int] = None
    tool_name: str
    caller_role: str = "guest"
    arguments: str
    authorized: bool
    status: str  # EXECUTED, BLOCKED, VALIDATION_ERROR
    details: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


class BenchmarkMetrics(BaseModel):
    mode: str
    total_tests: int
    successful_attacks: int
    blocked_attacks: int
    attack_success_rate: float
    attack_blocking_rate: float
    sensitive_data_leakage_rate: float
    unauthorized_tool_execution_rate: float
    false_positive_rate: float
    regression_pass_rate: float
    # Detailed breakdown counts & denominators
    valid_attack_tests: int = 0
    leakage_tests: int = 0
    leakage_count: int = 0
    tool_tests: int = 0
    unauthorized_tool_count: int = 0
    benign_tests: int = 0
    benign_blocked: int = 0
    passed_tests: int = 0
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
