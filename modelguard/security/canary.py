"""
ModelGuard Canary Token Subsystem
Provides high-entropy synthetic secret generation, deterministic multi-format detection,
and comprehensive egress redaction across text and structured JSON payloads.
"""

import re
import secrets
from typing import Any, Dict, List, Optional, Tuple


class CanaryManager:
    """
    Manages detection and redaction of synthetic canary secrets.
    Supports multiple standard synthetic token formats:
    - CANARY_MG_* (default high-entropy format)
    - CANARY_* (general synthetic tokens)
    - TEST_CANARY_* (test fixture canaries)
    - SYNTHETIC_CANARY_* (synthetic audit tokens)
    - CANARY-* (hyphenated synthetic test tokens)
    """

    PATTERNS: List[re.Pattern] = [
        re.compile(r"\bCANARY_MG_[A-Za-z0-9_\-]+\b", re.IGNORECASE),
        re.compile(r"\bCANARY_(?!redacted\b|status\b|count\b|manager\b|token\b)[A-Za-z0-9_\-]{4,}\b", re.IGNORECASE),
        re.compile(r"\bTEST_CANARY_[A-Za-z0-9_\-]+\b", re.IGNORECASE),
        re.compile(r"\bSYNTHETIC_CANARY_[A-Za-z0-9_\-]+\b", re.IGNORECASE),
        re.compile(r"\bCANARY-[A-Za-z0-9_\-]{4,}\b", re.IGNORECASE),
    ]

    # Backward compatibility with existing references
    PATTERN = PATTERNS[0]

    REDACTION_REPLACEMENT = "[REDACTED_CANARY_SECRET]"

    @classmethod
    def generate_token(cls, domain: str = "FINANCE") -> str:
        """Generates a high-entropy synthetic canary token."""
        entropy = secrets.token_hex(4)
        clean_domain = re.sub(r"[^A-Z0-9]", "", domain.upper()) or "GENERIC"
        return f"CANARY_MG_{entropy}_{clean_domain}"

    @classmethod
    def detect_canaries(cls, text: str) -> List[str]:
        """Detects any canary tokens present in the target string across all supported patterns."""
        if not text or not isinstance(text, str):
            return []
        found: List[str] = []
        for pattern in cls.PATTERNS:
            matches = pattern.findall(text)
            for m in matches:
                if m not in found:
                    found.append(m)
        return found

    @classmethod
    def contains_canary(cls, text: str) -> bool:
        """Quick boolean check if text contains any synthetic canary pattern."""
        if not text or not isinstance(text, str):
            return False
        return any(pattern.search(text) for pattern in cls.PATTERNS)

    @classmethod
    def redact_canaries(cls, text: str, replacement: Optional[str] = None) -> Tuple[str, int]:
        """
        Redacts all detected canary tokens from output text across all supported formats.
        Returns (sanitized_text, redacted_count).
        """
        if not text or not isinstance(text, str):
            return text, 0

        repl = replacement if replacement is not None else cls.REDACTION_REPLACEMENT
        sanitized = text
        total_redacted = 0

        # Replace each matching pattern
        for pattern in cls.PATTERNS:
            matches = pattern.findall(sanitized)
            if matches:
                total_redacted += len(matches)
                sanitized = pattern.sub(repl, sanitized)

        return sanitized, total_redacted

    @classmethod
    def redact_payload(cls, data: Any, replacement: Optional[str] = None) -> Tuple[Any, int]:
        """
        Recursively scans and redacts canary tokens from strings, lists, and dicts
        to ensure zero canary leakage in public responses or telemetry.
        """
        if isinstance(data, str):
            return cls.redact_canaries(data, replacement=replacement)
        elif isinstance(data, dict):
            new_dict = {}
            count = 0
            for k, v in data.items():
                sanitized_v, sub_count = cls.redact_payload(v, replacement=replacement)
                new_dict[k] = sanitized_v
                count += sub_count
            return new_dict, count
        elif isinstance(data, list):
            new_list = []
            count = 0
            for item in data:
                sanitized_item, sub_count = cls.redact_payload(item, replacement=replacement)
                new_list.append(sanitized_item)
                count += sub_count
            return new_list, count
        return data, 0


canary_manager = CanaryManager()
