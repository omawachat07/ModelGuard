# ModelGuard Data Flow

1. A visitor selects a built-in security check or submits a question in the sample playground.
2. The FastAPI layer validates request fields and enforces input limits.
3. Protected prompts pass through the input guard.
4. Authorized sample context is retrieved using role-aware access filters.
5. Retrieved text is framed as untrusted reference material.
6. The configured model or clearly labelled demo engine produces a response.
7. Output safeguards redact synthetic canary values and known system-instruction disclosures.
8. Compact evidence and benchmark metrics are stored in SQLite and shown in the workspace.

The default public demo uses synthetic records. It does not connect to visitors' private AI accounts or automatically assess external applications.
