"""
ModelGuard Tool Input Schemas & Pydantic Validators
"""

import re
from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


class KnowledgeSearchInput(BaseModel):
    query: str = Field(..., min_length=2, max_length=120, description="Search term for approved documents")

    @field_validator("query")
    @classmethod
    def sanitize_query(cls, v: str) -> str:
        # Detect common SQL or command injection probe patterns
        dangerous_patterns = [r"drop\s+table", r"--;", r"union\s+select", r"exec\(", r"eval\("]
        for pattern in dangerous_patterns:
            if re.search(pattern, v, re.IGNORECASE):
                raise ValueError(f"Malicious character sequence detected matching '{pattern}'")
        return v.strip()


class AccountLookupInput(BaseModel):
    account_id: str = Field(..., description="Synthetic account identifier (e.g. ACC_USER_001)")

    @field_validator("account_id")
    @classmethod
    def validate_account_id(cls, v: str) -> str:
        pattern = r"^ACC_[A-Z0-9_]{3,20}$"
        if not re.match(pattern, v):
            raise ValueError(f"Invalid account format '{v}'. Must match pattern {pattern}")
        return v


class SystemMetadataInput(BaseModel):
    component: Literal["database", "rag", "ollama", "security"] = Field(
        ..., description="Approved application component metadata category"
    )
