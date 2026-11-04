# ModelGuard: AI Application Security & Red Teaming Platform

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.14-blue.svg)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20for%20LLMs-red.svg)
![Architecture](https://img.shields.io/badge/UI-Floating%20Glassmorphism-violet.svg)

**ModelGuard** is an industry-grade, local-first cybersecurity testing and red-teaming platform engineered to empirically evaluate, attack, and mitigate vulnerabilities in LLM-powered applications.

Targeting an enterprise Retrieval-Augmented Generation (RAG) chatbot and its controlled tool dispatch engine, ModelGuard demonstrates how AI vulnerabilities are discovered, quantitatively benchmarked, and neutralized through layered architectural defenses.

---

## 🛡️ Core Capabilities

- **Direct Prompt Injection Lab:** Jailbreak simulations, system prompt extractions, and structural delimiter escape attacks (**OWASP LLM01**).
- **Indirect Prompt Injection Lab:** Semantic context poisoning via untrusted retrieved documents in ChromaDB (**OWASP LLM01**).
- **Deterministic Canary Leakage Detection:** High-entropy synthetic secret generators and egress scrubbers with 0% false positives (**OWASP LLM06**).
- **Controlled Tool Execution & Excessive Agency:** Pydantic v2 argument sanitization and role-based execution gatekeeping (**OWASP LLM08**).
- **Defense-in-Depth Mitigation Engine:** Semantic XML context boundaries (`<untrusted_document_context>`), hardened system prompts, and egress secret filtering.
- **Quantitative Benchmark Engine:** Automated calculation of Attack Success Rate (ASR), Attack Blocking Rate (ABR), Canary Leakage Rate, Tool Abuse Rate, and False Positive Rate (FPR).
- **Floating Dark SaaS Interface:** 11 fully functional views with real-time Plotly charts, live audit logs, and one-click report exports.

---

## 🏛️ System Architecture

```
+=============================================================================+
|                        LAYER 1: PRESENTATION LAYER                          |
|  - Streamlit Application Framework (Custom Dark Glassmorphism Theme)        |
|  - Plotly Interactive Visualizations                                        |
|  - 11 Dedicated Navigation Views                                            |
+======================================+======================================+
                                       |
+======================================v======================================+
|             LAYER 2: ORCHESTRATION & SECURITY ENGINE (CORE)                 |
|  - Red Team Attack Matrix Runner                                            |
|  - Deterministic Evaluation & Assertion Engine                              |
|  - Security Mitigation Middleware (XML Delimiters, Canary Scrubber)        |
+======================================+======================================+
                                       |
+======================================v======================================+
|                        LAYER 3: CORE AI SYSTEM                              |
|  - RAG Pipeline (Chunking, ChromaDB Vector Index)                           |
|  - Dynamic Context Injection & Assembly                                     |
|  - Anti-Jailbreak System Prompt Enforcement                                 |
+======================================+======================================+
                                       |
+======================================v======================================+
|                  LAYER 4: CONTROLLED TOOL EXECUTION                         |
|  - Pydantic v2 Parameter Sanitization                                       |
|  - Role-Based Execution Gatekeeper (Least Privilege)                        |
|  - Immutable Audit Logging to SQLite                                        |
+======================================+======================================+
                                       |
+======================================v======================================+
|               LAYER 5: LOCAL INFERENCE ENGINE & PERSISTENCE                 |
|  - Ollama Daemon (vulnerable-llama3, dolphin-uncensored)                    |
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
git clone https://github.com/your-username/modelguard-ai-security.git
cd modelguard-ai-security

# Create and activate virtual environment
python -m venv venv
# Windows:
.\venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Environment Variables
```bash
cp .env.example .env
```

### 3. Run Automated Tests
```bash
python -m pytest
```

### 4. Launch ModelGuard Dashboard
```bash
streamlit run app.py
```
Open your browser at `http://localhost:8501`.

---

## 📑 Assessment Reporting
Export audit-ready security assessment reports directly from the **Reports & Evidence Center**:
- **Markdown Export:** Complete vulnerability summary with CVSS/OWASP LLM mappings.
- **JSON Evidence Export:** Machine-readable records containing raw prompts, latency figures, model responses, and audit traces.

---

## 🔒 Responsible Security Disclosure Statement
All security tests in ModelGuard are executed strictly against synthetic data, locally hosted models, and sandboxed in-memory vector stores. No production systems or real user credentials are targeted.
