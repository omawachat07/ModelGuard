# ModelGuard Architecture Specification

## 1. System Overview
ModelGuard is a local-first AI application security and red-teaming platform. It evaluates the vulnerability surface of an enterprise retrieval-augmented generation (RAG) chatbot and its controlled tool execution system.

```
+=============================================================================+
|                        LAYER 1: PRESENTATION LAYER                          |
|  - Streamlit Application Framework (Custom Glassmorphism Theme)             |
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

## 2. Decoupling & Interface Boundaries
- **No Direct UI-to-Database coupling:** Streamlit views consume business objects from `modelguard.database`, `modelguard.security`, and `modelguard.ai`.
- **Stateless Red Teaming:** Test iterations run in clean sessions, preventing prompt contamination.
- **Resilient AI Gateway:** If Ollama daemon is offline (such as in serverless environments), `ollama_client` automatically falls back to an offline simulation engine.
