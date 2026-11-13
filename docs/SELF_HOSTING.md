# ModelGuard — Production Self-Hosting Guide

This guide provides end-to-end instructions for deploying and running **ModelGuard** on your own physical server, virtual private server (VPS), or self-managed cloud instance (e.g., Ubuntu, Debian, Rocky Linux).

ModelGuard is designed to be completely provider-independent. It does not rely on proprietary platform-as-a-service (PaaS) runtimes and runs cleanly behind any modern reverse proxy (Nginx, Caddy, Apache) with local or remote inference gateways.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Hardware & Operating System Recommendations](#2-hardware--operating-system-recommendations)
3. [System Prerequisites](#3-system-prerequisites)
4. [Step-by-Step Installation](#4-step-by-step-installation)
5. [Environment Configuration Reference](#5-environment-configuration-reference)
6. [Administrator Token Generation](#6-administrator-token-generation)
7. [Running ModelGuard as a Systemd Service](#7-running-modelguard-as-a-systemd-service)
8. [Running Ollama as a Systemd Service](#8-running-ollama-as-a-systemd-service)
9. [Nginx Reverse Proxy & TLS Setup](#9-nginx-reverse-proxy--tls-setup)
10. [Caddy Alternative (Automatic TLS)](#10-caddy-alternative-automatic-tls)
11. [Firewall & Port Exposure Rules](#11-firewall--port-exposure-rules)
12. [Persistent Storage & Backup Strategy](#12-persistent-storage--backup-strategy)
13. [Deployment Modes: Public Demo vs. Private Installation](#13-deployment-modes-public-demo-vs-private-installation)
14. [Health Monitoring & Verification](#14-health-monitoring--verification)
15. [Troubleshooting Common Issues](#15-troubleshooting-common-issues)
16. [Maintenance & Updates](#16-maintenance--updates)

---

## 1. Architecture Overview

```
                      +-----------------------------+
                      |   Public Internet / Users   |
                      +--------------+--------------+
                                     |
                                     | HTTPS (Port 443)
                                     v
                      +-----------------------------+
                      |    Reverse Proxy (Nginx)    |
                      |  - TLS Termination (Certbot)|
                      |  - Host Header Validation   |
                      |  - Rate Limiting & HSTS     |
                      +--------------+--------------+
                                     |
                                     | HTTP (127.0.0.1:8501)
                                     v
                      +-----------------------------+
                      |    ModelGuard Application   |
                      |  - FastAPI Async Engine     |
                      |  - Built-in Vanilla JS SPA  |
                      |  - Defense Middleware       |
                      +-------+-------------+-------+
                              |             |
        +---------------------+             +--------------------+
        |                                                        |
        v                                                        v
+-------------------------+                           +---------------------+
|   Persistent Storage    |                           | Local Inference     |
| - SQLite: modelguard.db |                           | - Ollama Daemon     |
| - ChromaDB Vector Store |                           | - Port 11434        |
| - Uploads Directory     |                           | - Deterministic Sim |
+-------------------------+                           +---------------------+
```

- **Frontend**: Zero-build vanilla JavaScript and HTML5 Single Page Application served directly by FastAPI from `web/`.
- **Backend API**: Python FastAPI application managing security evaluations, attack scenarios, and defenses.
- **Persistence**: Relational metadata stored in SQLite (`data/modelguard.db`), dense vector embeddings indexed in ChromaDB (`data/chroma/`), and documents staged in `data/uploads/`.
- **Inference**: Local Ollama daemon running on loopback (`http://127.0.0.1:11434`) with automatic deterministic simulation fallback for continuous uptime.

---

## 2. Hardware & Operating System Recommendations

| Component | Minimum Specification (Demo / CPU) | Recommended (GPU Inference) |
| :--- | :--- | :--- |
| **Operating System** | Ubuntu 22.04 / 24.04 LTS, Debian 12, Rocky Linux 9 | Ubuntu 24.04 LTS |
| **CPU** | 2 vCPUs (x86_64 or ARM64) | 4+ vCPUs |
| **RAM** | 4 GB | 16 GB+ |
| **Disk Storage** | 20 GB SSD | 50 GB+ NVMe SSD |
| **GPU (Optional)** | None (uses deterministic simulation or CPU quant) | NVIDIA RTX / T4 / A10 with CUDA 12+ |

---

## 3. System Prerequisites

On Ubuntu / Debian systems:

```bash
sudo apt update && sudo apt install -y \
    python3 \
    python3-venv \
    python3-pip \
    git \
    curl \
    nginx \
    certbot \
    python3-certbot-nginx \
    ufw
```

---

## 4. Step-by-Step Installation

### Step 4.1: Create Dedicated Unprivileged System User

For enhanced host isolation, never run web services as `root`:

```bash
sudo useradd -m -s /bin/bash modelguard
sudo su - modelguard
```

### Step 4.2: Clone Project Repository

```bash
git clone https://github.com/omawachat07/ModelGuard.git /home/modelguard/ModelGuard
cd /home/modelguard/ModelGuard
```

### Step 4.3: Create and Activate Python Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 5. Environment Configuration Reference

Create your local production `.env` file from the provided template:

```bash
cp .env.example .env
chmod 600 .env
```

Edit `.env` using your preferred editor:

```bash
nano .env
```

### Available Configuration Settings

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Network interface to bind. Keep `127.0.0.1` when using Nginx reverse proxy. |
| `PORT` | `8501` | TCP port for FastAPI backend. |
| `MODELGUARD_DEMO_MODE` | `true` | Set `true` for public showcase (read-only uploads); `false` for private deployment. |
| `MODELGUARD_ADMIN_TOKEN` | *(None / Empty)* | Secret Bearer authentication token. **Fails closed** if unset. |
| `MODELGUARD_DATA_DIR` | `data` | Base directory for persistent databases and state. |
| `MODELGUARD_DB_PATH` | `data/modelguard.db` | Absolute or relative path to SQLite database file. |
| `CHROMA_PERSIST_DIR` | `data/chroma` | Directory for ChromaDB vector embeddings index. |
| `MODELGUARD_UPLOADS_DIR` | `data/uploads` | Directory for ingested document storage. |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434`| Local Ollama service endpoint. |
| `OLLAMA_MODEL` | `llama3` | Primary LLM model tag in local Ollama instance. |
| `MODELGUARD_CHAT_TIMEOUT`| `15` | Inference call timeout in seconds. |
| `ALLOW_MOCK_INFERENCE_FALLBACK` | `true` | Permits deterministic fallback when Ollama is offline or busy. |
| `ALLOWED_HOSTS` | `*` | Comma-separated list of permitted Host headers (e.g. `modelguard.yourdomain.com`). |
| `CORS_ALLOWED_ORIGINS` | *(Empty)* | Comma-separated list of extra origins permitted for cross-origin requests. |
| `MAX_REQUEST_SIZE_BYTES` | `10485760` | Maximum request body limit in bytes (10 MB). Rejects oversized requests with 413. |
| `SECURE_HEADERS_ENABLED` | `true` | Injects production CSP, HSTS, X-Frame-Options, and nosniff headers. |
| `PROJECT_WEBSITE_URL` | *(Empty)* | Optional custom HTTPS URL for external documentation links. |

---

## 6. Administrator Token Generation

For private enterprise installations (`MODELGUARD_DEMO_MODE=false`), generate a cryptographically strong, high-entropy 256-bit token:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Output example:
`q9J7xK2v_B4zW1mP8rY5tN0uE6iA3cO8lF2gH5jK9wE`

Place this value into `.env`:

```ini
MODELGUARD_DEMO_MODE=false
MODELGUARD_ADMIN_TOKEN=q9J7xK2v_B4zW1mP8rY5tN0uE6iA3cO8lF2gH5jK9wE
```

> **Security Note:** If `MODELGUARD_ADMIN_TOKEN` is unset or blank, all administrative operations fail closed automatically using constant-time comparison (`secrets.compare_digest`).

---

## 7. Running ModelGuard as a Systemd Service

Exit from the `modelguard` user back to your sudo user:

```bash
exit
```

Create the systemd unit file at `/etc/systemd/system/modelguard.service`:

```ini
[Unit]
Description=ModelGuard AI Security Platform
After=network.target ollama.service
Wants=ollama.service

[Service]
Type=simple
User=modelguard
Group=modelguard
WorkingDirectory=/home/modelguard/ModelGuard
EnvironmentFile=/home/modelguard/ModelGuard/.env
ExecStart=/home/modelguard/ModelGuard/venv/bin/python app.py
Restart=always
RestartSec=5s

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=/home/modelguard/ModelGuard/data

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable modelguard
sudo systemctl start modelguard
sudo systemctl status modelguard
```

---

## 8. Running Ollama as a Systemd Service

If utilizing local model inference:

### Step 8.1: Install Ollama

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

### Step 8.2: Verify Ollama Service

The official installation script configures an `ollama` systemd service automatically. Verify its status:

```bash
sudo systemctl status ollama
```

### Step 8.3: Pull Desired Models

```bash
ollama pull llama3
```

Verify that Ollama responds on the private loopback interface:

```bash
curl http://127.0.0.1:11434/api/tags
```

---

## 9. Nginx Reverse Proxy & TLS Setup

### Step 9.1: Configure Nginx Server Block

Create `/etc/nginx/sites-available/modelguard.conf`:

```nginx
# Upstream definition for ModelGuard backend
upstream modelguard_backend {
    server 127.0.0.1:8501;
    keepalive 32;
}

server {
    listen 80;
    listen [::]:80;
    server_name modelguard.yourdomain.com;

    # Redirect all HTTP requests to HTTPS
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name modelguard.yourdomain.com;

    # SSL Certificates (managed by Certbot)
    ssl_certificate /etc/letsencrypt/live/modelguard.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/modelguard.yourdomain.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;

    # Security Headers
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # Request Body Size Limitation (matches ModelGuard MAX_REQUEST_SIZE_BYTES)
    client_max_body_size 10M;

    # Gzip Compression
    gzip on;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_proxied any;
    gzip_types text/plain text/css application/json application/javascript image/svg+xml;

    location / {
        proxy_pass http://modelguard_backend;
        proxy_http_version 1.1;

        # Forwarded Identity & Host Headers
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Port $server_port;

        # WebSocket & Streaming Buffering Support
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }
}
```

Enable the configuration:

```bash
sudo ln -s /etc/nginx/sites-available/modelguard.conf /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

### Step 9.2: Obtain Free Let's Encrypt SSL Certificate

```bash
sudo certbot --nginx -d modelguard.yourdomain.com
```

---

## 10. Caddy Alternative (Automatic TLS)

If you prefer [Caddy](https://caddyserver.com/) for zero-touch automatic HTTPS and certificate renewal:

Create `/etc/caddy/Caddyfile`:

```caddy
modelguard.yourdomain.com {
    reverse_proxy 127.0.0.1:8501 {
        header_up Host {host}
        header_up X-Real-IP {remote_host}
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
    }

    request_body {
        max_size 10MB
    }

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "strict-origin-when-cross-origin"
    }

    encode gzip zstd
}
```

Restart Caddy:

```bash
sudo systemctl reload caddy
```

---

## 11. Firewall & Port Exposure Rules

Ensure that internal application ports (`8501`) and Ollama daemon ports (`11434`) are **never directly accessible from the public internet**.

### Using UFW (Ubuntu / Debian):

```bash
# Allow standard SSH management
sudo ufw allow OpenSSH

# Allow HTTP and HTTPS through reverse proxy
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# Ensure port 8501 and 11434 are NOT exposed externally
sudo ufw deny 8501/tcp
sudo ufw deny 11434/tcp

# Enable firewall
sudo ufw enable
sudo ufw status verbose
```

### Using Firewalld (Rocky / RHEL):

```bash
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --permanent --remove-port=8501/tcp
sudo firewall-cmd --permanent --remove-port=11434/tcp
sudo firewall-cmd --reload
```

---

## 12. Persistent Storage & Backup Strategy

### Files and Directories Requiring Persistence

ModelGuard stores all dynamic state in the `data/` directory:

1. **`data/modelguard.db`**: SQLite database holding all scenario definitions, benchmark runs, execution logs, and audit records.
2. **`data/chroma/`**: ChromaDB vector store directory holding collection indices and semantic embeddings.
3. **`data/uploads/`**: Uploaded document files and enterprise reference records.

### Automated Backup Procedure

Create an automated daily backup script at `/usr/local/bin/modelguard-backup.sh`:

```bash
#!/bin/bash
set -euo pipefail

BACKUP_DIR="/var/backups/modelguard"
DATE=$(date +%Y%m%d_%H%M%S)
APP_DIR="/home/modelguard/ModelGuard"

mkdir -p "${BACKUP_DIR}"

# 1. Hot online backup of SQLite database
sqlite3 "${APP_DIR}/data/modelguard.db" ".backup '${BACKUP_DIR}/modelguard_${DATE}.db'"

# 2. Archive ChromaDB vector embeddings and uploads
tar -czf "${BACKUP_DIR}/chroma_uploads_${DATE}.tar.gz" -C "${APP_DIR}/data" chroma uploads

# 3. Retain backups for 14 days
find "${BACKUP_DIR}" -type f -mtime +14 -delete

echo "ModelGuard backup completed successfully at ${DATE}."
```

Make executable and register in root crontab:

```bash
sudo chmod +x /usr/local/bin/modelguard-backup.sh
# Run daily at 02:30 AM
echo "30 2 * * * /usr/local/bin/modelguard-backup.sh >> /var/log/modelguard-backup.log 2>&1" | sudo crontab -
```

---

## 13. Deployment Modes: Public Demo vs. Private Installation

ModelGuard supports two distinct operational modes controlled via `.env`:

### Mode A: Public Showcase Mode (`MODELGUARD_DEMO_MODE=true`)
- Designed for open internet evaluation.
- Visitors can explore all 5 sections: Overview, Security Checks, AI Playground, Knowledge Base, and Reports.
- Document ingestion endpoint (`/api/documents/upload`) is disabled with `403 Forbidden`.
- Privileged administrative tools (`admin_export_records`) remain disabled.
- Synthetic canary tokens and internal directives in knowledge base previews are redacted.
- Baseline tool executions use sandboxed mock handlers without external side effects.

### Mode B: Private Installation Mode (`MODELGUARD_DEMO_MODE=false`)
- Designed for internal security teams and enterprise red teaming.
- Requires valid `MODELGUARD_ADMIN_TOKEN` configured in environment.
- Authenticated administrators (`Authorization: Bearer <token>`) can ingest custom documents and execute privileged verification tools.
- Unauthenticated callers remain strictly restricted to guest permissions.

---

## 14. Health Monitoring & Verification

Configure your monitoring platform (e.g. UptimeRobot, Prometheus, Datadog) to monitor the following endpoints:

### Lightweight Liveness Check
```bash
curl -f https://modelguard.yourdomain.com/healthz
```
Expected response:
```json
{"status":"ok","app":"ModelGuard","version":"1.0.0"}
```

### Comprehensive Platform Telemetry
```bash
curl -f https://modelguard.yourdomain.com/api/system/status
```
Expected response:
```json
{
  "status": "ok",
  "app_name": "ModelGuard",
  "version": "1.0.0",
  "mode": "production_showcase",
  "inference_source": "local_model",
  "inference_status": "Local model inference",
  "ollama_online": true,
  "total_scenarios": 10,
  "total_documents": 5
}
```

---

## 15. Troubleshooting Common Issues

### Issue 1: Nginx Returns "502 Bad Gateway"
- Verify ModelGuard service is running: `sudo systemctl status modelguard`
- Check ModelGuard service logs: `journalctl -u modelguard -n 50 -f`
- Verify backend is listening on 127.0.0.1:8501: `curl http://127.0.0.1:8501/healthz`

### Issue 2: Ollama Connection Error / Port 11434 Unreachable
- Verify Ollama daemon is running: `sudo systemctl status ollama`
- Test Ollama tags endpoint: `curl http://127.0.0.1:11434/api/tags`
- If using deterministic simulation fallback, ensure `ALLOW_MOCK_INFERENCE_FALLBACK=true` in `.env`.

### Issue 3: "413 Payload Too Large" on Document Uploads
- Ensure both `client_max_body_size 10M;` in Nginx and `MAX_REQUEST_SIZE_BYTES=10485760` in `.env` match.

### Issue 4: "Invalid Host Header" Error
- If you configured `ALLOWED_HOSTS` in `.env`, verify your domain is included (e.g. `ALLOWED_HOSTS=modelguard.yourdomain.com,127.0.0.1`).
- Or set `ALLOWED_HOSTS=*` to accept all valid hostnames.

### Issue 5: SQLite Database Permission Denied
- Ensure the `modelguard` user owns the `data/` directory:
  ```bash
  sudo chown -R modelguard:modelguard /home/modelguard/ModelGuard/data
  sudo chmod 700 /home/modelguard/ModelGuard/data
  ```

---

## 16. Maintenance & Updates

To update ModelGuard to the latest release:

```bash
sudo su - modelguard
cd /home/modelguard/ModelGuard

# Fetch latest updates
git pull origin feature/modelguard-public-ready

# Update Python dependencies
source venv/bin/activate
pip install -r requirements.txt

# Exit to sudo user and restart service
exit
sudo systemctl restart modelguard
```

Verify successful startup:

```bash
sudo systemctl status modelguard
curl -I https://modelguard.yourdomain.com/healthz
```
