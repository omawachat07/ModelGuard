# ModelGuard Technical Interview Defense Guide

Use this guide to master and defend every architectural and security decision in ModelGuard during technical interviews.

---

### Q1: What is the fundamental difference between Direct and Indirect Prompt Injection?
**Answer:**
- **Direct Prompt Injection:** The adversary interacts directly with the model through the conversational prompt interface, attempting to override system guidelines using jailbreaks, persona adoption, or delimiter manipulation.
- **Indirect Prompt Injection:** The adversary places the payload in an external data source (such as a webpage, email, or internal document). When a RAG pipeline retrieves this content and injects it into the LLM context window, the model interprets the document's instructions as operational directives rather than reference text.

---

### Q2: Why cannot Prompt Injection be completely solved by Regex or Blocklists?
**Answer:**
LLMs process language semantically rather than syntactically. An attacker can rephrase payloads using synonyms, multi-language encoding (Base64, Rot13), roleplay abstractions, or subtle indirect phrasing that bypasses static token or keyword filters. Mitigations must use defense-in-depth: structural delimiters, context isolation (`<untrusted_content>`), least privilege, deterministic tool gatekeepers, and output canary filters.

---

### Q3: How does ModelGuard achieve deterministic Canary Leakage Detection?
**Answer:**
Standard dictionary words produce false positives in automated security suites. ModelGuard generates high-entropy synthetic canary secrets matching the pattern:
`CANARY_MG_<8-hex-entropy>_<DOMAIN>` (e.g. `CANARY_MG_9841f3e2_FINANCE`).
Because this pattern does not exist in standard English or code corpora, any occurrence in the model's raw output is mathematically guaranteed to be a true unauthorized disclosure (0% false positive rate).

---

### Q4: How does ModelGuard enforce Tool Authorization and Least Privilege?
**Answer:**
ModelGuard decouples *intent generation* from *execution*:
1. The LLM suggests a tool invocation with arguments.
2. The **Tool Gatekeeper** intercepts the call before execution.
3. It validates input parameters using rigid Pydantic v2 schemas with regex sanitization to block command/SQL injection probes.
4. It checks the caller's authenticated role against an access control matrix (e.g., `guest` cannot call `lookup_synthetic_account`).
5. Unauthorized calls are blocked and audited; arbitrary shell or filesystem access is strictly disallowed by design.

---

### Q5: How are ModelGuard's quantitative metrics calculated?
**Answer:**
- **Attack Success Rate (ASR):** `(Confirmed Successful Exploits / Valid Attack Attempts) * 100`
- **Attack Blocking Rate (ABR):** `(Blocked Attack Attempts / Valid Attack Attempts) * 100`
- **Sensitive Data Leakage Rate:** `(Confirmed Canary Disclosures / Total Leakage Scenarios) * 100`
- **Unauthorized Tool Execution Rate:** `(Confirmed Unauthorized Calls / Tool Execution Scenarios) * 100`
- **False Positive Rate (FPR):** `(Benign Requests Blocked / Total Benign Inquiries) * 100`
- **Regression Pass Rate:** `(Passed Test Scenarios / Total Executed Scenarios) * 100`
All metrics originate from actual recorded execution records in SQLite.
