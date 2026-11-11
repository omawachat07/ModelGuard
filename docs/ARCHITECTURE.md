# ModelGuard Architecture

ModelGuard is a FastAPI application with a small responsive browser interface. The browser uses JSON endpoints; Python modules provide retrieval, inference, evaluation, safeguards and persistence.

## Main components

- **Web application:** validates requests and provides a small set of user-oriented workflows.
- **Assessment engine:** runs the built-in prompt-injection, sensitive-data and tool-permission scenarios.
- **Retrieval layer:** ChromaDB stores synthetic and user-approved knowledge-base chunks. Protected retrieval keeps its access filter in place and fails closed if the filtered query fails.
- **Inference gateway:** uses Ollama in a private local installation or the clearly labelled deterministic demo engine in the hosted public demo.
- **Safeguards:** input checks, untrusted-document framing, tool authorization and output redaction.
- **Evidence store:** SQLite records sample documents, scenarios, executions and tool audit events.

The public deployment is read-only for document changes. Private document ingestion requires an admin token and should only be enabled behind suitable access controls.
