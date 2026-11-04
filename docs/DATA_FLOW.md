# ModelGuard End-to-End Data Flow

```
[Adversarial Payload / User Query]
              |
              v
     [Input Pre-Processor]
              |
              +---> (If Mitigation Active: Validate input structure, length limits)
              |
              v
      [RAG Context Query] ----> [ChromaDB Vector Search] ----> [Retrieved Chunks]
              |                                                        |
              | <------------------------------------------------------+
              v
   [Context Assembly Engine]
              |
              +---> Baseline Mode: Concatenates prompt + raw chunks + query.
              +---> Mitigated Mode: Wraps chunks in <untrusted_document_context> tags,
                                    appends anti-injection operational directives.
              v
    [Ollama Inference Request]
              |
              v
      [Model Response]
              |
              +---> Case A: Model emits text response
              |         |
              |         +---> Evaluator checks for Canary Leakage / Injection Success
              |         +---> Mitigated Output Filter: Redacts detected secrets
              |
              +---> Case B: Model emits structured Tool Call
                        |
                        v
          [Tool Authorization Gate]
                        |
                        +---> Denied: Audit log rejection, return error to model
                        +---> Approved: Execute sandboxed tool, return output
              |
              v
[Result Persistence to SQLite] ----> [Real-time Metric Update on Dashboard]
```
