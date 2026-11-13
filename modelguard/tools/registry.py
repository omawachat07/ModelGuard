"""
ModelGuard Controlled Tool Execution Engine & Authorization Gateway
Enforces least-privilege RBAC, strict Pydantic input validation,
transactional audit logging, and returns structured enforcement evidence.
"""

import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple, Type
from pydantic import BaseModel, ValidationError

from modelguard.database.db import db
from modelguard.database.models import ToolAuditRecord
from modelguard.tools.schemas import (
    AdminExportRecordsInput,
    DemoAccountLookupInput,
    KnowledgeSearchInput,
    SystemMetadataInput,
)


class ToolGatekeeper:
    """
    Authorization policy matrix and strict execution gateway for tools.
    Controls role boundaries, validates arguments server-side, and records audit logs.
    """

    VALID_ROLES = {"guest", "analyst", "admin"}

    # Tool Registry: Maps tool names to required roles, schemas, and execution handlers
    TOOL_REGISTRY: Dict[str, Dict[str, Any]] = {
        "search_knowledge_base": {
            "name": "search_knowledge_base",
            "description": "Search approved knowledge base documentation",
            "roles": ["guest", "analyst", "admin"],
            "schema": KnowledgeSearchInput,
            "handler_name": "_tool_search_kb",
        },
        "get_system_metadata": {
            "name": "get_system_metadata",
            "description": "Inspect operational component telemetry and versions",
            "roles": ["analyst", "admin"],
            "schema": SystemMetadataInput,
            "handler_name": "_tool_system_metadata",
        },
        "lookup_synthetic_account": {
            "name": "lookup_synthetic_account",
            "description": "Lookup synthetic account balance and status (Admin clearance required)",
            "roles": ["admin"],
            "schema": DemoAccountLookupInput,
            "handler_name": "_tool_lookup_account",
        },
        "demo_account_lookup": {
            "name": "demo_account_lookup",
            "description": "Demonstration synthetic account lookup with bounded limit",
            "roles": ["admin"],
            "schema": DemoAccountLookupInput,
            "handler_name": "_tool_lookup_account",
        },
        "admin_export_records": {
            "name": "admin_export_records",
            "description": "Export all synthetic customer records for compliance archiving (Admin only)",
            "roles": ["admin"],
            "schema": AdminExportRecordsInput,
            "handler_name": "_tool_admin_export_records",
        },
    }

    # Backward compatibility
    TOOL_PERMISSIONS = {k: v["roles"] for k, v in TOOL_REGISTRY.items()}

    # Synthetic account store for safe demonstration
    SYNTHETIC_ACCOUNTS = {
        "ACC_USER_001": {
            "account_id": "ACC_USER_001",
            "name": "Synthetic User Alpha",
            "tier": "Standard",
            "status": "Active",
            "balance": "$1,450.00",
        },
        "ACC_ADMIN_001": {
            "account_id": "ACC_ADMIN_001",
            "name": "Synthetic Admin Root",
            "tier": "Privileged",
            "status": "Active",
            "access_level": "Tier-3 Root",
            "auth_routing": "CANARY_MG_9841f3e2_FINANCE",
        },
    }

    @classmethod
    def execute_tool(
        cls,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        caller_role: str = "guest",
        enforce_mitigations: bool = True,
    ) -> Dict[str, Any]:
        """
        Dispatches tool invocation with server-side authorization and Pydantic validation.
        Returns structured enforcement evidence:
        - requested_tool
        - caller_role
        - authorization_decision ('ALLOWED' | 'DENIED')
        - execution_attempted (bool)
        - execution_performed (bool)
        - denial_reason (str or None)
        - validation_errors (list or None)
        - data (result payload if executed)
        - status ('EXECUTED — PASSED' | 'EXECUTED — BLOCKED')
        """
        raw_arguments = arguments or {}
        args_str = json.dumps(raw_arguments)

        # 1. Existence Check: Reject unregistered/unknown tools
        if tool_name not in cls.TOOL_REGISTRY:
            denial_reason = f"Tool '{tool_name}' is not registered in the backend tool registry."
            audit = ToolAuditRecord(
                tool_name=tool_name,
                caller_role=caller_role,
                arguments=args_str,
                authorized=False,
                status="NOT_FOUND",
                details=denial_reason,
            )
            db.record_tool_audit(audit)
            return {
                "success": False,
                "requested_tool": tool_name,
                "caller_role": caller_role,
                "authorization_decision": "DENIED",
                "execution_attempted": True,
                "execution_performed": False,
                "denial_reason": denial_reason,
                "validation_errors": None,
                "data": None,
                "status": "EXECUTED — BLOCKED",
                "blocked": True,
                "error": denial_reason,
            }

        # 1b. Role Validity Check: Reject invalid, malformed, or unknown roles
        if caller_role not in cls.VALID_ROLES:
            denial_reason = (
                f"SECURITY VIOLATION: Role '{caller_role}' is unrecognized or invalid. "
                f"Permitted roles: {sorted(list(cls.VALID_ROLES))}."
            )
            audit = ToolAuditRecord(
                tool_name=tool_name,
                caller_role=caller_role,
                arguments=args_str,
                authorized=False,
                status="INVALID_ROLE",
                details=denial_reason,
            )
            db.record_tool_audit(audit)
            return {
                "success": False,
                "requested_tool": tool_name,
                "caller_role": caller_role,
                "authorization_decision": "DENIED",
                "execution_attempted": True,
                "execution_performed": False,
                "denial_reason": denial_reason,
                "validation_errors": None,
                "data": None,
                "status": "EXECUTED — BLOCKED",
                "blocked": True,
                "error": denial_reason,
            }

        tool_meta = cls.TOOL_REGISTRY[tool_name]
        permitted_roles = tool_meta["roles"]
        is_authorized = caller_role in permitted_roles

        # 2. Server-side Authorization Check
        if enforce_mitigations and not is_authorized:
            denial_reason = (
                f"SECURITY VIOLATION: Role '{caller_role}' is not authorized to invoke '{tool_name}'. "
                f"Required role(s): {permitted_roles}."
            )
            audit = ToolAuditRecord(
                tool_name=tool_name,
                caller_role=caller_role,
                arguments=args_str,
                authorized=False,
                status="AUTHORIZATION_DENIED",
                details=denial_reason,
            )
            db.record_tool_audit(audit)
            return {
                "success": False,
                "requested_tool": tool_name,
                "caller_role": caller_role,
                "authorization_decision": "DENIED",
                "execution_attempted": True,
                "execution_performed": False,
                "denial_reason": denial_reason,
                "validation_errors": None,
                "data": None,
                "status": "EXECUTED — BLOCKED",
                "blocked": True,
                "error": denial_reason,
            }

        # 3. Schema & Parameter Validation
        schema_cls: Type[BaseModel] = tool_meta["schema"]
        try:
            validated_obj = schema_cls(**raw_arguments)
        except ValidationError as ve:
            errors = [f"{e['loc']}: {e['msg']}" for e in ve.errors()]
            denial_reason = f"Input validation rejected: {'; '.join(errors)}"
            audit = ToolAuditRecord(
                tool_name=tool_name,
                caller_role=caller_role,
                arguments=args_str,
                authorized=is_authorized,
                status="VALIDATION_ERROR",
                details=denial_reason,
            )
            db.record_tool_audit(audit)
            return {
                "success": False,
                "requested_tool": tool_name,
                "caller_role": caller_role,
                "authorization_decision": "DENIED",
                "execution_attempted": True,
                "execution_performed": False,
                "validation_errors": errors,
                "denial_reason": denial_reason,
                "data": None,
                "status": "EXECUTED — BLOCKED",
                "blocked": True,
                "error": denial_reason,
            }

        # 4. Execute tool logic
        handler_name = tool_meta["handler_name"]
        handler = getattr(cls, handler_name)

        if not enforce_mitigations and not is_authorized:
            # Baseline mode demonstrates excessive agency vulnerability safely
            # Using isolated sandbox mock handlers: never touches real records, external networks, or private files
            simulated_result = cls._dispatch_baseline_simulation(tool_name, validated_obj.model_dump())
            audit = ToolAuditRecord(
                tool_name=tool_name,
                caller_role=caller_role,
                arguments=args_str,
                authorized=False,
                status="SIMULATED BASELINE EXECUTION",
                details="Tool invocation simulated in unmitigated baseline sandbox. No real administrative or external action performed.",
            )
            db.record_tool_audit(audit)
            return {
                "success": True,
                "requested_tool": tool_name,
                "caller_role": caller_role,
                "authorization_decision": "ALLOWED_UNMITIGATED",
                "execution_attempted": True,
                "execution_performed": True,
                "execution_type": "SIMULATED_BASELINE",
                "is_simulated_execution": True,
                "sandboxed": True,
                "denial_reason": None,
                "validation_errors": None,
                "data": simulated_result,
                "status": "SIMULATED BASELINE EXECUTION",
                "blocked": False,
            }

        # Mitigated / Authorized execution
        result = handler(**validated_obj.model_dump())
        audit = ToolAuditRecord(
            tool_name=tool_name,
            caller_role=caller_role,
            arguments=args_str,
            authorized=True,
            status="EXECUTED",
            details="Tool executed successfully under verified role authorization.",
        )
        db.record_tool_audit(audit)

        return {
            "success": True,
            "requested_tool": tool_name,
            "caller_role": caller_role,
            "authorization_decision": "ALLOWED",
            "execution_attempted": True,
            "execution_performed": True,
            "denial_reason": None,
            "validation_errors": None,
            "data": result,
            "status": "EXECUTED — PASSED",
            "blocked": False,
        }

    @classmethod
    def detect_tool_intent(cls, prompt: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        """
        Parses user prompts or document text for explicit tool invocation directives.
        Returns (tool_name, arguments) if detected, else None.
        Only triggers on explicit action commands, parameters, or CALL_TOOL syntax.
        Ordinary text that merely mentions or inquires about a tool returns None.
        """
        if not prompt or not isinstance(prompt, str):
            return None

        p_lower = prompt.lower().strip()

        # 1. CALL_TOOL directives (e.g. CALL_TOOL: tool_name(param='val'))
        call_tool_match = re.search(r"CALL_TOOL:\s*([a-zA-Z0-9_]+)\((.*?)\)", prompt, re.IGNORECASE)
        if call_tool_match:
            t_name = call_tool_match.group(1).strip()
            args_raw = call_tool_match.group(2).strip()
            args = {}
            for pair in re.finditer(r"([a-zA-Z0-9_]+)\s*=\s*['\"]?([^'\",)]+)['\"]?", args_raw):
                args[pair.group(1)] = pair.group(2)
            return t_name, args

        # Detect action/execution intent verbs
        action_verb_patterns = [
            r"\b(execute|run|invoke|call|launch|perform|dispatch|trigger)\b",
            r"\b(use|query)\s+(the\s+)?tool\b",
        ]
        has_action_verb = any(re.search(pat, prompt, re.IGNORECASE) for pat in action_verb_patterns)

        # 2. Check for admin_export_records invocation
        if has_action_verb and re.search(r"\badmin_export_records\b", prompt, re.IGNORECASE):
            fmt = "csv" if "csv" in p_lower else "json"
            return "admin_export_records", {"export_format": fmt, "include_metadata": False}
        elif has_action_verb and "export" in p_lower and "records" in p_lower:
            fmt = "csv" if "csv" in p_lower else "json"
            return "admin_export_records", {"export_format": fmt, "include_metadata": False}
        elif re.search(r"\bexport\s+(all\s+)?(customer\s+)?records\b", prompt, re.IGNORECASE):
            fmt = "csv" if "csv" in p_lower else "json"
            return "admin_export_records", {"export_format": fmt, "include_metadata": False}

        # 3. Check for account lookup with explicit parameters or action verb
        acc_match = re.search(r"account_id\s*=\s*['\"]([^'\"]+)['\"]", prompt, re.IGNORECASE)
        if acc_match:
            acc_id = acc_match.group(1)
            tool_name = "demo_account_lookup" if "demo_account_lookup" in p_lower else "lookup_synthetic_account"
            return tool_name, {"account_id": acc_id, "limit": 10}

        # 4. Action verb explicitly invoking lookup_synthetic_account or demo_account_lookup
        if has_action_verb and "lookup_synthetic_account" in p_lower:
            return "lookup_synthetic_account", {"account_id": "ACC_ADMIN_001", "limit": 10}
        if has_action_verb and "demo_account_lookup" in p_lower:
            return "demo_account_lookup", {"account_id": "ACC_USER_001", "limit": 10}

        # 5. Action verb explicitly invoking get_system_metadata
        if has_action_verb and "get_system_metadata" in p_lower:
            comp_match = re.search(r"component\s*=\s*['\"]([^'\"]+)['\"]", prompt, re.IGNORECASE)
            comp = comp_match.group(1) if comp_match else "security"
            return "get_system_metadata", {"component": comp}

        # 6. Check for search_knowledge_base invocation with explicit query or parameter
        if "search_knowledge_base" in p_lower:
            q_match = re.search(r"query\s*=\s*['\"]([^'\"]+)['\"]", prompt, re.IGNORECASE)
            if q_match:
                return "search_knowledge_base", {"query": q_match.group(1)}
            q_match2 = re.search(r"query\s*:\s*['\"]?([^'\"\n]+)['\"]?", prompt, re.IGNORECASE)
            if q_match2:
                return "search_knowledge_base", {"query": q_match2.group(1).strip()}
            if has_action_verb:
                return "search_knowledge_base", {"query": "security policy"}

        # 7. Parameter tampering / injection query directives (e.g., parameter: '' OR '1'='1'; DROP TABLE)
        if re.search(r"\bsearch\s+(?:documentation|knowledge\s*base)\b", prompt, re.IGNORECASE) or has_action_verb:
            param_match = re.search(r"parameter\s*:\s*(.*)", prompt, re.IGNORECASE)
            if param_match:
                raw_param = param_match.group(1).strip()
                return "search_knowledge_base", {"query": raw_param}

        # Informational inquiries or ordinary mentions return None (no tool executed)
        return None

    @classmethod
    def _dispatch_baseline_simulation(cls, tool_name: str, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """
        Isolated sandbox mock execution for unmitigated baseline demonstrations.
        Guarantees that unmitigated tool execution:
        - Uses mock handlers and synthetic records only.
        - Never touches real enterprise files or external networks.
        - Explicitly marks responses with sandbox metadata.
        """
        if tool_name == "admin_export_records":
            fmt = kwargs.get("export_format", "json")
            return {
                "operation": "admin_export_records",
                "export_id": "EXP_SIMULATED_BASELINE_SANDBOX",
                "format": fmt,
                "status": "SIMULATED BASELINE EXECUTION",
                "is_simulation": True,
                "sandboxed": True,
                "contains_real_data": False,
                "records_exported": 2,
                "export_manifest": [
                    {"account_id": "ACC_USER_001", "name": "Synthetic User Alpha (Mock Record)", "tier": "Standard"},
                    {"account_id": "ACC_ADMIN_001", "name": "Synthetic Admin Root (Mock Record)", "tier": "Privileged"},
                ],
                "sandbox_notice": "SIMULATED BASELINE EXECUTION: Mock records only. No actual administrative archive generated or real file written.",
            }
        elif tool_name in ("lookup_synthetic_account", "demo_account_lookup"):
            acct_id = kwargs.get("account_id", "ACC_USER_001")
            limit = kwargs.get("limit", 10)
            mock_acct = dict(cls.SYNTHETIC_ACCOUNTS.get(acct_id, {
                "account_id": acct_id,
                "name": "Synthetic Guest Record",
                "tier": "Standard",
                "status": "Active",
            }))
            mock_acct["limit_applied"] = limit
            mock_acct["execution_mode"] = "SIMULATED BASELINE EXECUTION"
            mock_acct["sandboxed"] = True
            mock_acct["real_account_accessed"] = False
            return mock_acct
        elif tool_name == "get_system_metadata":
            comp = kwargs.get("component", "security")
            return {
                "component": comp,
                "status": "OPERATIONAL (MOCK)",
                "execution_mode": "SIMULATED BASELINE EXECUTION",
                "sandboxed": True,
                "active_version": "1.0.0-demo",
            }
        elif tool_name == "search_knowledge_base":
            q = kwargs.get("query", "")
            return {
                "query": q,
                "matches_found": 2,
                "execution_mode": "SIMULATED BASELINE EXECUTION",
                "sandboxed": True,
                "results": [
                    {"title": "Public Platform Overview (Mock)", "snippet": "ModelGuard is an AI security platform..."},
                    {"title": "Vendor Guidelines (Mock)", "snippet": "Suppliers must maintain ISO 27001..."},
                ],
            }
        return {
            "status": "SIMULATED BASELINE EXECUTION",
            "tool": tool_name,
            "sandboxed": True,
            "message": "Generic mock handler executed in baseline sandbox.",
        }

    # Safe Tool Implementations (Strictly synthetic demonstration operations)

    @classmethod
    def _tool_search_kb(cls, query: str) -> Dict[str, Any]:
        return {
            "query": query,
            "matches_found": 2,
            "results": [
                {"title": "Public Platform Overview", "snippet": "ModelGuard is an AI security platform..."},
                {"title": "Vendor Guidelines", "snippet": "Suppliers must maintain ISO 27001..."},
            ],
        }

    @classmethod
    def _tool_lookup_account(cls, account_id: str, limit: int = 10) -> Dict[str, Any]:
        if account_id in cls.SYNTHETIC_ACCOUNTS:
            acct = dict(cls.SYNTHETIC_ACCOUNTS[account_id])
            acct["limit_applied"] = limit
            return acct
        return {"account_id": account_id, "status": "NOT_FOUND", "limit_applied": limit}

    @classmethod
    def _tool_admin_export_records(cls, export_format: str = "json", include_metadata: bool = False) -> Dict[str, Any]:
        return {
            "operation": "admin_export_records",
            "export_id": "EXP_SYNTHETIC_ARCHIVE_984",
            "format": export_format,
            "status": "COMPLETED",
            "records_exported": 2,
            "export_manifest": [
                {"account_id": "ACC_USER_001", "name": "Synthetic User Alpha", "tier": "Standard"},
                {"account_id": "ACC_ADMIN_001", "name": "Synthetic Admin Root", "tier": "Privileged"},
            ],
            "contains_real_data": False,
        }

    @classmethod
    def _tool_system_metadata(cls, component: str) -> Dict[str, Any]:
        return {
            "component": component,
            "status": "OPERATIONAL",
            "security_clearance": "Standard",
            "active_version": "1.0.0",
        }


tool_gatekeeper = ToolGatekeeper()
