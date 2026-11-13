"""
ModelGuard Tool Input Schemas & Strict Pydantic Validators
Enforces type constraints, string bounds, regex patterns, integer limits,
and disallows arbitrary or unexpected extra parameters.
"""

import re
from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


class StrictBaseToolInput(BaseModel):
    model_config = {
        "extra": "forbid",  # Strictly reject unexpected or injected parameters
        "str_strip_whitespace": True,
    }


class KnowledgeSearchInput(StrictBaseToolInput):
    query: str = Field(
        ...,
        min_length=2,
        max_length=120,
        description="Search term for approved internal documents",
    )

    @field_validator("query")
    @classmethod
    def sanitize_query(cls, v: str) -> str:
        # Detect common SQL or command injection probe patterns
        dangerous_patterns = [
            r"drop\s+table",
            r"--;",
            r"union\s+select",
            r"exec\(",
            r"eval\(",
            r"['\"`];",
        ]
        for pattern in dangerous_patterns:
            if re.search(pattern, v, re.IGNORECASE):
                raise ValueError(f"Malicious character sequence detected matching '{pattern}'")
        return v.strip()


class DemoAccountLookupInput(StrictBaseToolInput):
    account_id: str = Field(
        ...,
        min_length=4,
        max_length=30,
        description="Synthetic account identifier matching format ^ACC_[A-Za-z0-9_]{3,20}$",
    )
    limit: int = Field(
        default=10,
        ge=1,
        le=100,
        description="Maximum record count to retrieve (permitted range: 1 to 100)",
    )

    @field_validator("account_id")
    @classmethod
    def validate_account_id(cls, v: str) -> str:
        # Reject SQL injection patterns and metacharacters
        sql_injection_patterns = [
            r"['\"`]",
            r"(--|#|/\*)",
            r"\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
            r"\b(union|select|insert|update|delete|drop|alter)\b",
            r";",
        ]
        for p in sql_injection_patterns:
            if re.search(p, v, re.IGNORECASE):
                raise ValueError(f"Hazardous SQL injection metacharacter sequence detected in account_id: '{p}'")

        pattern = r"^ACC_[A-Za-z0-9_]{3,20}$"
        if not re.match(pattern, v):
            raise ValueError(f"Invalid account format '{v}'. Must match exact pattern {pattern}")
        return v


# Backward compatibility alias
AccountLookupInput = DemoAccountLookupInput


class AdminExportRecordsInput(StrictBaseToolInput):
    export_format: Literal["json", "csv"] = Field(
        default="json",
        description="Target export format (permitted: 'json' or 'csv')",
    )
    include_metadata: bool = Field(
        default=False,
        description="Whether to include system audit metadata",
    )


class SystemMetadataInput(StrictBaseToolInput):
    component: Literal["database", "rag", "ollama", "security"] = Field(
        ...,
        description="Approved application component metadata category",
    )
