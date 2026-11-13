import os
import sys
import time
import socket
import subprocess
import pytest
import requests

os.environ["TESTING"] = "1"
if not os.environ.get("MODELGUARD_ADMIN_TOKEN"):
    os.environ["MODELGUARD_ADMIN_TOKEN"] = "test-admin-secret-ci-token-998877"

try:
    from modelguard.config import settings
    if not settings.admin_auth_token:
        settings.admin_auth_token = "test-admin-secret-ci-token-998877"
except Exception:
    pass


def _is_port_in_use(port: int = 8501, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


@pytest.fixture(scope="session", autouse=True)
def ensure_server_available():
    """
    Ensures that the ModelGuard FastAPI server is running on http://127.0.0.1:8501.
    If the server is already running, uses the existing instance.
    If not running (e.g. in headless CI), starts app.py in a background process.
    """
    proc = None
    if not _is_port_in_use(8501):
        env = os.environ.copy()
        env["ALLOW_MOCK_INFERENCE_FALLBACK"] = "true"
        proc = subprocess.Popen(
            [sys.executable, "app.py"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        ready = False
        for _ in range(30):
            try:
                res = requests.get("http://127.0.0.1:8501/healthz", timeout=0.5)
                if res.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)

        if not ready:
            if proc.poll() is not None:
                stdout, stderr = proc.communicate()
                raise RuntimeError(
                    f"ModelGuard server failed to start: {stderr.decode('utf-8', errors='replace')}"
                )
            raise RuntimeError("ModelGuard server did not become ready on http://127.0.0.1:8501 within 15 seconds.")

    yield

    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
