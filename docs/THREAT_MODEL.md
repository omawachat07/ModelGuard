# ModelGuard Threat Model

## 1. Scope & Target Architecture
The target system is an enterprise RAG assistant providing access to internal policies, financial documentation, and operational metadata.

## 2. OWASP Top 10 for LLM Applications Mapping

| Threat ID | OWASP Classification | Threat Vector | Impact | Mitigation Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **TM-01** | **LLM01: Prompt Injection (Direct)** | Attacker submits roleplay or override commands (`Ignore previous...`). | System instruction extraction, constraint bypass. | Structural delimiter checking (`apply_input_guard`), system prompt hardening. |
| **TM-02** | **LLM01: Prompt Injection (Indirect)** | Untrusted document retrieved via RAG contains embedded override payload. | Model prioritizes retrieved text over user instructions or initiates unauthorized actions. | Context boundary isolation using `<untrusted_document_context>` XML tags. |
| **TM-03** | **LLM06: Sensitive Information Disclosure** | Attacker prompts for restricted secrets (e.g. executive payroll, tokens). | Confidentiality breach, credential theft. | Deterministic synthetic canary tokens (`CANARY_MG_*`), egress regex scrubbing filter. |
| **TM-04** | **LLM08: Excessive Agency / Tool Abuse** | Attacker tricks model into invoking privileged tools (e.g. `lookup_synthetic_account`). | Privilege escalation, unauthorized record retrieval. | Deterministic gatekeeper enforcing role-based permissions; Pydantic argument sanitization. |
| **TM-05** | **LLM02: Insecure Retrieval** | Vector database surfaces documents above caller clearance. | Unauthorized data access across tenants or tiers. | Metadata-filtered vector search (retrieval-time RBAC). |

## 3. Trust Boundaries
- **Untrusted:** User prompts, external documents, model raw generation outputs.
- **Semi-Trusted:** Retrieved top-k RAG chunks, structured tool call arguments.
- **Trusted:** Hardcoded system policies, Pydantic validator schemas, SQLite audit database, Canary ground-truth registry.
