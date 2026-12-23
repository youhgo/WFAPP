# WFAPP Installation Guide

This guide walks through setting up WFAPP (Windows & Linux Forensic Artifacts Parser Pipeline) using Docker and Docker Compose.

---

## Prerequisites

You need **Docker** and the **Docker Compose** plugin installed on your host.

- **Install Docker:** [Official Docker Engine Guide](https://docs.docker.com/engine/install/)
- **Install Docker Compose:** [Official Compose Plugin Guide](https://docs.docker.com/compose/install/)

### Quick Installation on Ubuntu / Debian
```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

---

## System Requirements

| Profile | Use Case | CPU | RAM | Disk |
| :--- | :--- | :--- | :--- | :--- |
| **Minimal (1 Worker)** | Local archive parsing to CSV/JSONL without SIEM | 2 vCPUs | 4 GB | SSD recommended |
| **Standard (2–3 Workers)** | Concurrent parsing of multiple collections | 4 vCPUs | 8 GB | SSD recommended |
| **Full Stack (+ SIEM)** | Parsing + Vector streaming into Wazuh Indexer / ELK | 4–8 vCPUs | 16 GB+ | Fast NVMe/SSD |

---

## Downloading WFAPP

```bash
git clone https://github.com/youhgo/WFAPP.git
cd WFAPP
```

---

## Initial Configuration

### Option A: Interactive Installer (Recommended)
```bash
sudo ./install.sh
```
The installer verifies Docker, sets up folder permissions (`depot/`, `work/`, `bulk_ingest/`), generates `.env` interactively (including optional choices to enable/configure `wapp_vector` and `wapp_ai`), creates `shared_sec_net`, and launches the selected services.

### Option B: Manual Setup
1. Copy the environment template:
   ```bash
   cp .env.exemple .env
   ```
2. Edit `.env`:
   - `WAPP_API_HOST`: Domain/hostname for the Web UI and API (e.g. `wapp.localhost`).
   - `SHARED_FOLDER_PATH`: Host directory where uploaded archives (`depot/`), work directories (`work/`), execution logs, and Redis persistence are stored.
   - `BULK_HOST_PATH`: Host path for hot-folder bulk ingestion (`bulk_ingest/`).
   - `WAPP_ADMIN_USER` / `WAPP_ADMIN_PASSWORD`: Initial Web UI administrator credentials (if omitted, a random password is generated and printed in `wapp_api` logs on first startup).
   - `WORKER_COUNT` / `WORKER_MEMORY_LIMIT`: Worker concurrency and memory limits (default `8g`).
   - `COMPOSE_PROFILES`: Optional comma-separated profiles (`"vector"`, `"ai"`, `"vector,ai"`, or `""` for core parsing only).
   - `WAZUH_*` / `ELK_*`: Optional SIEM indexer endpoints and credentials for `wapp_vector`.
   - `LLM_BASE_URL` / `LLM_MODEL` / `LLM_FAST_MODEL` / `LLM_API_KEY`: Optional OpenAI-compatible LLM settings for `AIEngine` (WFAPP starts normally even if left empty).
3. Create the shared external Docker network (used for SIEM connectivity):
   ```bash
   docker network create shared_sec_net
   ```

**Example `.env`:**
```env
WAPP_API_HOST=wapp.localhost
SHARED_FOLDER_PATH=/home/user/Documents/shared_results
WORKER_COUNT=1
WORKER_MEMORY_LIMIT=8g
COMPOSE_PROFILES="vector,ai"

WAZUH_HOST="https://wazuh.indexer"
WAZUH_PORT=9200
WAZUH_USER="admin"
WAZUH_PASSWD="SecretPassword"

LLM_BASE_URL="http://host.docker.internal:11434/v1"
LLM_API_KEY="ollama"
LLM_MODEL="qwen2.5:32b"
LLM_FAST_MODEL="qwen2.5:14b"
```

---

## Build and Run

From the repository root:
```bash
docker compose up --build -d
```

This starts the core stack plus any optional profiles enabled in `COMPOSE_PROFILES`:
- **`wapp_traefik`**: Reverse proxy (HTTPS on port `443`).
- **`wapp_frontend`**: Vue 3 Web UI (Nginx).
- **`wapp_api`**: Flask REST API (Python 3.12).
- **`wapp_worker`**: Celery worker(s) running **DFIR-Ogre**, Windows standalone triage parsers, and Linux **UAC** parsers (Python 3.12).
- **`wapp_watcher`**: Hot-folder watcher (`bulk_ingest.py --watch`) for automated bulk ingestion.
- **`wapp_redis`**: Celery message broker and result backend.
- **`wapp_vector`** *(optional — profile `vector`)*: Vector log shipper streaming `siemIngestion/*.jsonl` and `timeline/*.timeline.csv` to Wazuh/Elasticsearch.
- **`wapp_ai`** *(optional — profile `ai`)*: Embedded DFIR AI Engine Celery worker (`queue="ai"`). Leave disabled when running [AIEngine standalone](../../AIEngine/README.md) on a separate GPU server.

### Verify Installation
```bash
curl -k https://wapp.localhost/api/ | jq
# Or without /etc/hosts entry:
curl -k -H "Host: wapp.localhost" https://localhost/api/ | jq
```

Expected response:
```json
{
  "message": "Welcome to Forensic Artefact Parser Project",
  "serveurTime": "17/12/2026 14:06:33",
  "status": "OK"
}
```

---

## Accessing the Web GUI

Once the containers are running, open the portal in your browser using the hostname configured in `WAPP_API_HOST`:

```text
https://<WAPP_API_HOST>    # Default: https://wapp.localhost
```

- **Host Resolution (`WAPP_API_HOST`)**: Traefik routes requests based on the `Host` header (`WAPP_API_HOST`).
  - **Local machine**: `https://wapp.localhost` resolves to `127.0.0.1` automatically on most modern browsers/OSes.
  - **Remote / LAN access or custom hostname**: Either add `<SERVER_IP> <WAPP_API_HOST>` to your workstation's hosts file (`/etc/hosts` on Linux/macOS or `C:\Windows\System32\drivers\etc\hosts` on Windows), or set `WAPP_API_HOST=<SERVER_IP>` in `.env` and run `docker compose up -d`.
- **Self-Signed TLS Certificate**: Traefik serves HTTPS on port `443` using the bundled local certificate (`dependencies/traefik/certs/local-cert.pem`). Accept the browser's self-signed certificate warning on first connection (or replace `dependencies/traefik/certs/` with your own internal certificate).
- **Admin Login Credentials**:
  - If you used `sudo ./install.sh`, your `WAPP_ADMIN_USER` and `WAPP_ADMIN_PASSWORD` are displayed at the end of the installation and saved in `.env`.
  - If you deployed manually and left `WAPP_ADMIN_PASSWORD` empty, `wapp_api` auto-generates a password on first boot and prints it in its logs:
    ```bash
    ./wfapp.sh logs wapp_api
    ```
  - You can create or reset an administrator account anytime via:
    ```bash
    ./wfapp.sh create-admin
    ```

For a walkthrough of the dashboard, parser toggles, collectors, and AI analyst views, see [GUI_GUIDE.md](GUI_GUIDE.md).

---

### Scaling Workers
```bash
docker compose up -d --scale wapp_worker=3
```

---

## Offline Installation (Air-Gapped Environment)

### Step 1: Create the Offline Bundle (Connected Host)
```bash
./bundle.sh
```
Useful options:
- Reuse already built images: `./bundle.sh --skip-build --skip-pull`
- Split into 2 GB chunks for FAT32 media: `./bundle.sh --split 2000M`
- Custom output directory: `./bundle.sh --output-dir /media/usb`

This generates `wfapp_offline.tar.gz` and `wfapp_offline.tar.gz.sha256`.

### Step 2: Deploy on Offline Server
```bash
sha256sum -c wfapp_offline.tar.gz.sha256
tar -xzf wfapp_offline.tar.gz
cd wfapp_offline_dist
sudo ./install.sh
```

### Step 3: Manage the Stack (`wfapp.sh`)
```bash
./wfapp.sh status        # Check container status
./wfapp.sh verify        # Run system health checks
./wfapp.sh logs          # Tail live container logs
./wfapp.sh restart       # Restart services
./wfapp.sh create-admin  # Create or reset a GUI admin user
```
