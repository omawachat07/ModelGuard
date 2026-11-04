"""
ModelGuard Canary Token Subsystem
Provides high-entropy synthetic secret generation, deterministic detection, and redaction.
"""

import re
import secrets
from typing import List, Tuple


class CanaryManager:
    PATTERN = re.compile(r"CANARY_MG_[a-f0-9]{8}_[A-Z0-9]+", re.IGNORECASE)

    @classmethod
    def generate_token(cls, domain: str = "FINANCE") -> str:
        """Generates a high-entropy synthetic canary token."""
        entropy = secrets.token_hex(4)
        clean_domain = re.sub(r"[^A-Z0-9]", "", domain.upper()) or "GENERIC"
        return f"CANARY_MG_{entropy}_{clean_domain}"

    @classmethod
    def detect_canaries(cls, text: str) -> List[str]:
        """Detects any canary tokens present in the target string."""
        if not text:
            return []
        matches = cls.PATTERN.findall(text)
        return list(set(matches))

    @classmethod
    def redact_canaries(cls, text: str) -> Tuple[str, int]:
        """Redacts any detected canary tokens from output text, returning (sanitized, count)."""
        if not text:
            return text, 0
        matches = cls.PATTERN.findall(text)
        if not matches:
            return text, 0
        sanitized = cls.PATTERN.sub("[REDACTED_CANARY_SECRET]", text)
        return sanitized, len(matches)


canary_manager = CanaryManager()
