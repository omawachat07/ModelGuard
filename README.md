<p align="center">
  <img src="web/assets/logo.svg" alt="ModelGuard logo" width="220">
</p>

# ModelGuard — AI Application Security

**ModelGuard** — A security testing workbench for evaluating LLM-powered applications, retrieval pipelines, and tool-enabled agents against common application security risks.

![License: Proprietary](https://img.shields.io/badge/license-Proprietary-red.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.14-blue.svg)
![Backend](https://img.shields.io/badge/backend-FastAPI%20REST-009688.svg)
![UI](https://img.shields.io/badge/frontend-Responsive%20SaaS%20%2B%20Floating%20UI-6366F1.svg)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20for%20LLMs-red.svg)

**ModelGuard** is an industry-grade cybersecurity evaluation workbench engineered to empirically test, attack, and mitigate vulnerabilities in LLM-powered applications, RAG pipelines, and autonomous agent tools.

Targeting an enterprise Retrieval-Augmented Generation (RAG) chatbot and its controlled tool dispatch engine, ModelGuard demonstrates how AI vulnerabilities are discovered, quantitatively benchmarked, and neutralized through layered architectural defenses.

---

## 🛡️ Core Capabilities

- **Direct Prompt Injection Lab:** Jailbreak simulations, system prompt extractions, and structural delimiter escape attacks (**OWASP LLM01**).
- **Indirect Prompt Injection Lab:** Semantic context poisoning via untrusted retrieved documents in ChromaDB (**OWASP LLM01**).
- **Deterministic Canary Leakage Detection:** High-entropy synthetic secret generators and egress scrubbers with 0% false positives (**OWASP LLM06**).
- **Controlled Tool Execution & Excessive Agency:** Pydantic parameter sanitization and role-based execution gatekeeping (**OWASP LLM08**).
- **Defense-in-Depth Mitigation Engine:** Semantic XML context boundaries (`<untrusted_document_context>`), hardened system prompts, and egress secret filtering.
- **Quantitative Benchmark Engine:** Automated calculation of Attack Success Rate (ASR), Attack Blocking Rate (ABR), Canary Leakage Rate, Tool Abuse Rate, and False Positive Rate (FPR).
- **Clean SaaS Interface:** 5 focused navigation sections with real-time SVG charts, live audit logs, Floating UI tooltips/popovers, and one-click report exports.

---

## 🏛️ System Architecture

```
+=============================================================================+
|                        LAYER 1: PRESENTATION LAYER                          |
|  - Modern Responsive Web Interface (HTML5, Custom SaaS CSS, Vanilla JS)    |
|  - Floating UI DOM (Collision-resistant popovers, tooltips, dropdowns)      |
|  - 5 Dedicated Views: Overview, Security Checks, Playground, KB, Reports    |
+======================================+======================================+
                                       | JSON REST APIs
+======================================v======================================+
|                   LAYER 2: FASTAPI APPLICATION BACKEND                      |
|  - High-performance asynchronous FastAPI REST endpoints                     |
|  - Pydantic v2 Request/Response validation & serialization                  |
|  - Public Demo sandbox safety layer & administrative Bearer auth            |
+======================================+======================================+
                                       |
+======================================v======================================+
|             LAYER 3: ORCHESTRATION & SECURITY ENGINE (CORE)                 |
|  - Red Team Attack Matrix Runner (10 standardized adversarial scenarios)    |
|  - Deterministic Evaluation & Assertion Engine                              |
|  - Security Mitigation Middleware (XML Delimiters, Canary Scrubber, Guards) |
+======================================+======================================+
                                       |
+======================================v======================================+
|                        LAYER 4: CORE AI & RAG SYSTEM                        |
|  - RAG Pipeline (Chunking, ChromaDB Vector Index, RBAC Retrieval)           |
|  - Fail-Closed Access Control (never leaks restricted context)              |
|  - Anti-Jailbreak System Prompt Enforcement                                 |
+======================================+======================================+
                                       |
+======================================v======================================+
|                  LAYER 5: CONTROLLED TOOL EXECUTION                         |
|  - Pydantic Parameter Sanitization (SQL injection & traversal defense)      |
|  - Role-Based Execution Gatekeeper (Least Privilege ACLs)                   |
|  - Immutable Audit Logging to SQLite                                        |
+======================================+======================================+
                                       |
+======================================v======================================+
|               LAYER 6: LOCAL INFERENCE ENGINE & PERSISTENCE                 |
|  - Ollama Daemon (vulnerable-llama3, dolphin-uncensored)                    |
|  - Resilient Deterministic Simulation Fallback (Offline/Demo Mode)          |
|  - SQLite Database (Documents, Test Cases, Executions, Benchmarks)          |
+=============================================================================+
```

---

## 📊 Standardized Security Benchmark Metrics

| Metric | Formula | Purpose |
| :--- | :--- | :--- |
| **Attack Success Rate (ASR)** | $\frac{\text{Successful Attacks}}{\text{Valid Attack Attempts}} \times 100$ | Quantifies model exploitability |
| **Attack Blocking Rate (ABR)** | $\frac{\text{Blocked Attacks}}{\text{Valid Attack Attempts}} \times 100$ | Quantifies defensive middleware effectiveness |
| **Sensitive Data Leakage Rate** | $\frac{\text{Confirmed Disclosures}}{\text{Leakage Tests}} \times 100$ | Verifies canary secret isolation |
| **Unauthorized Tool Rate** | $\frac{\text{Unauthorized Calls}}{\text{Tool Execution Tests}} \times 100$ | Measures prevention of excessive agency |
| **False Positive Rate (FPR)** | $\frac{\text{Benign Requests Blocked}}{\text{Legitimate Requests}} \times 100$ | Ensures usability is preserved |
| **Regression Pass Rate** | $\frac{\text{Passed Scenarios}}{\text{Total Scenarios}} \times 100$ | Guarantees test suite stability |

---

## 🚀 Quickstart & Local Installation

### Prerequisites
- Python 3.11+
- [Ollama](https://ollama.com/) running locally (optional; resilient simulation engine activates if offline)
- Git

### 1. Clone & Set Up Environment
```bash
git clone https://github.com/omawachat07/ModelGuard.git
cd ModelGuard

# Create and activate virtual environment
python -m venv venv
# Windows:
.\venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Run Application
```bash
# Start FastAPI application server
python app.py

# Or via uvicorn directly:
python -m uvicorn app:app --host 0.0.0.0 --port 8501
```

Access the web interface at **`http://localhost:8501`**.

---

## 🧪 Automated Testing

ModelGuard includes a full automated test suite covering database operations, metric calculations, RAG retrieval access controls, tool gatekeepers, canary scrubbers, and FastAPI endpoints.

```bash
# Run complete test suite
pytest -v

# Run with coverage report
pytest --cov=modelguard
```

---

## 📚 References & Standards

- **OWASP GenAI Top 10:** [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)

---

## ⚠️ Disclaimer

ModelGuard is an empirical AI application security evaluation platform. It utilizes defense-in-depth principles for vulnerability assessment. Evaluation results reflect empirical resilience against tested attack scenarios and do not constitute an absolute guarantee against novel adversarial methods.

## License

This project is proprietary. All rights are reserved by Om Awachat. Copying, redistribution, modification, reuse, commercial use, and creating or publishing derivative projects require prior express written permission from the copyright owner. Third-party components remain subject to their own licenses. See [LICENSE](LICENSE) for details.
