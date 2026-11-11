# ModelGuard — AI Security Workspace

ModelGuard is a practical web application for understanding and checking common risks in AI assistants: prompt injection, unsafe retrieval, sensitive data exposure and excessive tool permissions.

The interface is a lightweight browser app served by **FastAPI**. The bundled sample knowledge base and tool operations use synthetic data.

## What visitors can do

- Run built-in security checks in baseline and protected modes.
- Review attack success, blocking, data exposure and tool-access outcomes.
- Try prompts in a protected sample assistant.
- Explore sample knowledge-base records without exposing restricted sample content.
- Download Markdown and JSON assessment summaries.

The shared public demo is read-only for documents. A private installation can enable document ingestion with an admin token.

## Run locally

Python 3.11 or newer is recommended.

\`\`\`bash
git clone https://github.com/omawachat07/ModelGuard.git
cd ModelGuard
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
\`\`\`

Open http://127.0.0.1:8501. Alternatively, run `python -m uvicorn app:app --reload` and open http://127.0.0.1:8000.

## AI inference

Ollama is optional for the public demo. With \`PUBLIC_DEMO_MODE=true\`, the app uses a clearly labelled deterministic demonstration engine and does not wait for a model running on a developer's computer.

For local real-model inference, install Ollama, pull a compatible model (for example \`llama3.2:3b\`), then set:

\`\`\`env
PUBLIC_DEMO_MODE=false
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2:3b
ALLOW_MOCK_INFERENCE_FALLBACK=true
MODELGUARD_ADMIN_TOKEN=your-long-random-secret
\`\`\`

Never expose an unauthenticated Ollama endpoint to the public internet.

## Deploy to Render

1. Open Render and choose **New → Blueprint**.
2. Connect the private \`omawachat07/ModelGuard\` repository.
3. Render reads \`render.yaml\`; review and deploy the web service.
4. Wait for the \`/healthz\` check to pass.

The hosted blueprint uses \`PUBLIC_DEMO_MODE=true\`, so visitors can explore checks without uploading documents or connecting to your local model.

**Storage note:** free hosted instances use ephemeral storage. Demo assessment history may reset when the service restarts or is redeployed. For persistent private use, attach a persistent disk mounted at \`/var/data\` and set:

\`\`\`env
MODELGUARD_DATA_DIR=/var/data
MODELGUARD_DB_PATH=/var/data/modelguard.db
CHROMA_PERSIST_DIR=/var/data/chroma
\`\`\`

## Private document ingestion

For a private installation only:

1. Set \`PUBLIC_DEMO_MODE=false\`.
2. Set \`MODELGUARD_ADMIN_TOKEN\` to a long random secret in your hosting environment.
3. Enter that token in the Knowledge Base page before adding a document.
4. Restrict access to the deployed workspace. Do not make a private document workspace publicly accessible without additional authentication and operational controls.

## Tests

\`\`\`bash
python -m pytest
\`\`\`

## Scope and limitations

- Default checks run against the included sample assistant and synthetic records. They do not automatically test an external chatbot.
- A simulated response demonstrates the assessment flow; it is not evidence that an actual model is resistant to attacks.
- Prompt-injection defenses reduce risk but do not guarantee immunity.
- Benchmark values depend on the current model, sample scenarios and safeguards.
- Only test systems and data you own or have explicit permission to assess.
