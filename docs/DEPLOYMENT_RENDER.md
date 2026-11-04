# ModelGuard Deployment Strategy: Local vs. Cloud (Render)

## 1. Local-First Architecture
In local development, ModelGuard runs with zero external API dependencies:
- **Inference:** Local Ollama daemon running at `http://127.0.0.1:11434`.
- **Vector Index:** Embedded ChromaDB in `data/chroma`.
- **Database:** SQLite file in `data/modelguard.db`.
- **Dashboard:** Streamlit running on `http://localhost:8501`.

## 2. Hosted Cloud Deployment on Render
Deploying to cloud platforms like Render introduces infrastructure constraints:

### Constraints & Solutions
1. **GPU & Memory Constraints:**
   - Standard free or low-tier Render Web Services provide limited CPU/RAM without dedicated GPUs.
   - Running an 8-billion parameter local model (like `llama3`) directly on a basic Render instance is computationally unfeasible.
   - **ModelGuard Solution:** When `OLLAMA_BASE_URL` is unreachable or in cloud deployment, ModelGuard's `OllamaClient` activates its built-in **Resilient Simulation Engine** (`ALLOW_MOCK_INFERENCE_FALLBACK=true`). This allows full interactive demonstration of all 11 dashboard pages, RAG retrieval, tool authorization gates, and metrics calculation without crashing.
   - **Production Remote Inference Option:** Configure `OLLAMA_BASE_URL` to point to a secured remote Ollama or vLLM instance with an API token.

2. **Streamlit Configuration on Render:**
   - Add `render.yaml` or create a Web Service with:
     - **Build Command:** `pip install -r requirements.txt`
     - **Start Command:** `streamlit run app.py --server.port $PORT --server.address 0.0.0.0 --server.headless true`
     - **Environment Variables:**
       - `PYTHON_VERSION=3.11.8` or `3.12.0`
       - `ALLOW_MOCK_INFERENCE_FALLBACK=true`

3. **Security Standards for Public Deployments:**
   - Never commit `.env` or hardcoded tokens.
   - Never expose an open or unauthenticated Ollama endpoint to the public internet.
   - Use HTTPS and reverse proxy authentication before exposing the dashboard externally.
