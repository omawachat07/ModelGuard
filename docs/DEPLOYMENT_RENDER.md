# Deploy ModelGuard

## Render public demo

1. In Render, select **New → Blueprint**.
2. Connect the private repository \`omawachat07/ModelGuard\`.
3. Render reads the \`render.yaml\` Blueprint. Review and deploy.
4. Check that the service health endpoint \`/healthz\` responds with an OK status.

The public Blueprint is configured with \`PUBLIC_DEMO_MODE=true\`. This keeps the shared demo read-only for document uploads and uses the sample inference engine. Visitors do not need a local model installed.

## Persistence

The free hosted filesystem is ephemeral. Sample execution history can reset after restarts or redeployments. If you need persistent records, attach a persistent disk mounted at \`/var/data\`, then set \`MODELGUARD_DATA_DIR=/var/data\`, \`MODELGUARD_DB_PATH=/var/data/modelguard.db\` and \`CHROMA_PERSIST_DIR=/var/data/chroma\`.

## Real model inference

A hosted service cannot access Ollama running on your personal computer. For real hosted inference, connect a private authenticated inference service and configure \`OLLAMA_BASE_URL\`. Never expose an unauthenticated Ollama service to the internet.

## Private document ingestion

Set \`PUBLIC_DEMO_MODE=false\` and provide a long random \`MODELGUARD_ADMIN_TOKEN\`. Keep the workspace behind authentication or another access-control layer. Do not enable private uploads on an openly accessible public instance.
