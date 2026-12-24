# WFAPP API Usage Guide

This guide documents the WFAPP REST API for automating Windows (DFIR-ORC / KAPE) and Linux (UAC) ingestion, monitoring Celery tasks, fetching live logs, downloading collectors, and managing DFIR-Ogre mappings.

> **Interactive Reference:** An integrated **API Docs** tab (`/api-docs`) is also available directly inside the Web GUI with a live cURL payload generator pre-filled with your API key.

---

## 1. Authentication

Every protected endpoint accepts either an authenticated session cookie or an API Key passed via HTTP headers:
- `X-API-Key: <YOUR_API_KEY>`
- `Authorization: Bearer <YOUR_API_KEY>`

### Verify Authentication (`GET /api/me`)
```bash
curl -k -X GET https://wapp.localhost/api/me \
  -H "X-API-Key: YOUR_API_KEY"
```

### Generate or Revoke API Key (`POST /api/me/api_key`)
Payload: `{"action": "generate"}` or `{"action": "revoke"}`.
```bash
curl -k -X POST https://wapp.localhost/api/me/api_key \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"action": "generate"}'
```

---

## 2. DFIR-ORC Native BITS Upload (`BITS_POST /api/parse/upload_orc_bits`)

WFAPP implements a minimal BITS server allowing DFIR-ORC agents to stream archives directly to the API (`Ping`, `Create-Session`, `Fragment`, `Close-Session`, `Cancel-Session`). Upon `Close-Session`, an `ORC` parsing job is automatically queued.

```xml
<Upload>
  <UploadMethod>BITS</UploadMethod>
  <Post>https://wapp.localhost/api/parse/upload_orc_bits?caseName=MyCustomCase&amp;machineName=HOST01</Post>
</Upload>
```

---

## 3. Submitting Forensic Archives

### A. Windows Collections (`POST /api/parse/parse_ogre`)
Supports **DFIR-ORC** (`.7z`, `.zip`) and **KAPE / Raw Folder** collections.

- **Content-Type:** `multipart/form-data`
- **Form Fields:**
  - `file`: Binary archive file (`.zip`, `.7z`, `.tar`, `.gz`, `.tgz`, `.xz`, `.bz2`)
  - `json`: Stringified JSON configuration:
    - `caseName` *(string, required)*
    - `machineName` *(string, required)*
    - `archiveType`: `"ORC"` (default) or `"KAPE"`
    - `parser_config` *(optional dict)*: Module toggles (`1` / `0`). Mandatory engine steps (`extract`, `ogre_preprocessor`, `ogre_generic`) are automatically enforced server-side. When `archiveType` is `"KAPE"`, ORC-only modules (`ogre_timeline`, `rename_from_orc`) are automatically disabled.
    - `artefact_config` *(optional dict)*:
      - `archive_password`: Custom decryption password (defaults to `"avproof"`).
      - `custom_ogre_yaml_content`: Custom DFIR-Ogre YAML configuration string overriding the default config.

```bash
curl -k -X POST https://wapp.localhost/api/parse/parse_ogre \
  -H "X-API-Key: YOUR_API_KEY" \
  -F "file=@/path/to/DFIR-ORC_DESKTOP.7z" \
  -F 'json={
    "archiveType": "ORC",
    "caseName": "INC-2026-01",
    "machineName": "DESKTOP-5491A",
    "parser_config": {
      "ogre_evtx": 1,
      "ogre_hive": 1,
      "ogre_mft": 1,
      "ogre_disk": 1,
      "ogre_process": 1,
      "ogre_lnk": 1,
      "ogre_prefetch": 1,
      "ogre_srum": 1,
      "ogre_webhistory": 1,
      "ogre_systeminfo": 1,
      "process": 1,
      "network": 1,
      "system_info": 1,
      "forensic_extras": 1,
      "ogre_timeline": 1,
      "create_timeline": 1,
      "clean_duplicates": 1,
      "ai_export": 1,
      "wazuh": 1
    },
    "artefact_config": {
      "archive_password": "avproof"
    }
  }'
```

### B. Linux / Unix UAC Collections (`POST /api/parse/parse_uac`)
Supports **UAC** archives (`.tar.gz`, `.tgz`, `.tar`, `.zip`, `.7z`). For password-protected `.zip` or `.7z` archives, pass `artefact_config.archive_password`.

```bash
curl -k -X POST https://wapp.localhost/api/parse/parse_uac \
  -H "X-API-Key: YOUR_API_KEY" \
  -F "file=@/path/to/uac-server01-linux.tar.gz" \
  -F 'json={
    "archiveType": "UAC",
    "caseName": "INC-2026-02",
    "machineName": "server01",
    "parser_config": {
      "bodyfile": 1,
      "uac_systeminfo": 1,
      "uac_process": 1,
      "uac_network": 1,
      "uac_history": 1,
      "uac_logs": 1,
      "uac_persistence": 1,
      "uac_packages": 0,
      "uac_timeline": 1,
      "uac_ai_export": 1,
      "siem_timeline": 1
    }
  }'
```

### Response (`202 Accepted`)
```json
{
  "message": "Your analysis request has been sent to the queue",
  "taskId": "1d8b8db0-77a8-4223-9566-6b2169528be6",
  "statusUri": "/api/get_task_status/1d8b8db0-77a8-4223-9566-6b2169528be6",
  "runningLogUri": "/api/running_log/1d8b8db0-77a8-4223-9566-6b2169528be6"
}
```

---

## 4. Monitoring & Controlling Tasks

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/get_running_tasks` | `GET` | List active and reserved Celery tasks with status and archive names |
| `/api/get_task_status/<task_id>` | `GET` | Retrieve Celery state (`PENDING`, `STARTED`, `SUCCESS`, `FAILURE`) and result |
| `/api/running_log/<task_id>` | `GET` | Fetch plain-text execution logs (`<task_id>_running.log`) |
| `/api/stop_task/<task_id>` | `POST` | Terminate a running task (`SIGKILL`) |
| `/api/get_worker_details` | `GET` | Inspect Celery worker pool statistics |

```bash
curl -k -H "X-API-Key: YOUR_API_KEY" https://wapp.localhost/api/get_task_status/1d8b8db0-77a8-4223-9566-6b2169528be6
curl -k -H "X-API-Key: YOUR_API_KEY" https://wapp.localhost/api/running_log/1d8b8db0-77a8-4223-9566-6b2169528be6
curl -k -X POST -H "X-API-Key: YOUR_API_KEY" https://wapp.localhost/api/stop_task/1d8b8db0-77a8-4223-9566-6b2169528be6
```

---

## 5. Plugins & DFIR-Ogre Configuration

- **List all registered Windows & Linux plugins (`GET /api/pipelines`)**:
  ```bash
  curl -k -H "X-API-Key: YOUR_API_KEY" https://wapp.localhost/api/pipelines
  ```
- **Query DFIR-Ogre YAML mappings (`GET /api/ogre_yaml_plugins`)**:
  ```bash
  curl -k -H "X-API-Key: YOUR_API_KEY" https://wapp.localhost/api/ogre_yaml_plugins
  ```
- **Toggle an Ogre YAML mapping (`POST /api/ogre_yaml_plugins`)**:
  ```bash
  curl -k -X POST https://wapp.localhost/api/ogre_yaml_plugins \
    -H "Content-Type: application/json" \
    -H "X-API-Key: YOUR_API_KEY" \
    -d '{"label": "amcache_program_xml", "enable": false}'
  ```

---

## 6. Collectors & User Administration

- **Collector metadata (`GET /api/binaries/info`)**
- **Download collectors (`GET`)**:
  - `/api/download/dfir-orc-full` (`DFIR-Orc.exe`)
  - `/api/download/dfir-orc-offlinemode` (`DFIR-Orc_offline.exe`)
  - `/api/download/dfir-orc-wmem` (`DFIR-Orc_wmem.exe`)
  - `/api/download/uac` (`uac.zip`)
- **User Administration (Admin Only)**:
  - `GET /api/users` — List all users
  - `POST /api/register` — Create a user account (`{"username": "...", "password": "..."}`)
  - `PUT /api/users/<user_id>` — Update username, password, `is_admin`, or API key
  - `DELETE /api/users/<user_id>` — Delete a user account

---

## 7. DFIR AI Multi-Agent Endpoints

Requires `LLM_BASE_URL` and `LLM_MODEL` configured in `.env` plus an active AI worker (`wapp_ai` or standalone `ai_worker` on `queue="ai"`).

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/ai/cases` | `GET` | List parsed cases/machines (`hasReport`, `hasAiPack`) and `llm_configured` status |
| `/api/ai/analyze` | `POST` | Queue 3-stage multi-agent investigation (`caseName`, `machineFolder`, optional `analystPrompt`) |
| `/api/ai/report` | `GET` | Poll by `taskId` or fetch existing `dfir_ai_report.md` (`caseName` + `machineFolder`) |
| `/api/ai/chat` | `POST` | Queue an interactive DFIR chat turn (`caseName`, `machineFolder`, `message`, `history`) |
| `/api/ai/chat` | `GET` | Poll chat result by `taskId` (`reply`, `tools_used`) |
