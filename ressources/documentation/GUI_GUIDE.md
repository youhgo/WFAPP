# WFAPP - Graphical User Interface (GUI) Guide

Welcome to the WFAPP Web Portal guide. The interface is built with Vue 3 and provides a unified dark-slate glassmorphism dashboard for Windows (DFIR-ORC / KAPE) and Linux (UAC) investigations.

---

## 1. Navigation Bar

The top navigation bar gives quick access to all portal sections:
- **Dashboard (`/`)**: Upload archives, configure parsers, and monitor running tasks with live logs.
- **Collectors (ORC / UAC) (`/downloads`)**: Download packaged Windows DFIR-ORC executables and the Linux UAC collector along with deployment commands.
- **Users & API Keys (`/users`)**: View your profile, generate/revoke your personal API key, and administer accounts (admin only).
- **API Docs (`/api-docs`)**: Interactive REST API reference with live cURL payload generator.

---

## 2. Login Page

<p align="center">
 <img src="../images/login.png" width="600" alt="Login Page">
</p>

- Secures the forensic portal using session cookies (`Flask-Login`).
- Initial admin credentials are configured via `WAPP_ADMIN_USER` / `WAPP_ADMIN_PASSWORD` in `.env` (or auto-generated in `wapp_api` logs on first boot).

---

## 3. Dashboard: Upload & Parser Configuration

<p align="center">
  <img src="../images/mainGui.png" width="850" alt="WFAPP Dashboard">
</p>

The Dashboard is split into two balanced areas: **Collection Submission** on the left and **Running Tasks** on the right. Use the top platform switcher to toggle between **Windows (DFIR-ORC / KAPE)**, **Linux (UAC)**, and **DFIR AI Analyst**.

### A. Windows (DFIR-ORC / KAPE) Tab
- **Case Metadata**:
  - **Case Name** & **Machine Name**: Used to organize `work/<case>/<machine>_<ts>/` and name SIEM indices (`wapp_<case>_<machine>_<category>`).
  - **Collection Type**: Choose **DFIR-ORC (.7z / .zip)** or **KAPE / Raw Folder**. Selecting **KAPE** automatically switches DFIR-Ogre to `ogre_kape.yaml` and disables ORC-only modules (`ogre_timeline`, `rename_from_orc`).
  - **Archive Password (optional)**: Custom decryption password (defaults to `avproof`).
- **Hidden Mandatory Engine Steps**:
  - Archive extraction (`extract`), DFIR-Ogre execution (`ogre_preprocessor`), and the generic Ogre fallback parser (`ogre_generic`) run automatically in the background and are hidden from the UI to keep the form uncluttered.
- **5 Parser & Export Cards** (with active/total counters, **All** / **None** quick toggles, **Recommended** preset, and non-overlapping **`ⓘ` hover tooltips** showing each module's description):
  1. **Pre-processing (Optional)**: *Reconstruct Windows Folder Tree* (`restore`), *Rename ORC Files via GetThis* (`rename_from_orc`).
  2. **DFIR-Ogre Parsers**: `ogre_evtx`, `ogre_hive`, `ogre_mft`, `ogre_disk`, `ogre_process`, `ogre_lnk`, `ogre_prefetch`, `ogre_srum`, `ogre_webhistory`, `ogre_systeminfo`.
  3. **Complementary Parsers**: `process`, `network`, `system_info`, `scripts`, `forensic_extras`.
  4. **Post-processing**: *Full Timeline (DFIR-Ogre)* (`ogre_timeline`, ORC-only), *Unified Small Timeline (CSV)* (`create_timeline`), *CSV Deduplication* (`clean_duplicates`), *AI-Optimized Export (parsed_for_ia)* (`ai_export`).
  5. **SIEM Exports**: *Ship to Wazuh (Vector)* (`wazuh`), *Ship to Elasticsearch (Vector)* (`elk`).
- **Custom DFIR-Ogre YAML (Optional)**: Drop a `.yaml` / `.yml` file (validated client-side before upload) to override the default Ogre mapping configuration.

### B. Linux (UAC) Tab
- **Auto-Detected Machine Name**: Dropping a UAC archive named `uac-<hostname>-...` automatically fills **Machine Name** if empty.
- **Archive Password (optional)**: Optional decryption password for password-protected `.zip` or `.7z` UAC archives.
- **Modules & Post-processing** (with `ⓘ` hover tooltips):
  1. **UAC Artifact Parsers**: `bodyfile`, `uac_systeminfo`, `uac_process`, `uac_network`, `uac_history`, `uac_logs`, `uac_journald` (optional), `uac_persistence`, `uac_packages`.
  2. **Timeline, AI & SIEM**: *Unified UAC Timeline (CSV)* (`uac_timeline`), *AI-Optimized Export (parsed_for_ia)* (`uac_ai_export`), and *Ship Timeline to SIEM* (`siem_timeline`, exports `*.timeline.csv` for Vector). `live_response/` is always copied automatically to `parsed/live_response/`.

### C. DFIR AI Multi-Agent Analyst Tab
- Requires `LLM_BASE_URL` and `LLM_MODEL` in `.env` and an active AI worker (`wapp_ai` via `COMPOSE_PROFILES="ai"` or a remote standalone `ai_worker`).
- **Case & Machine Selector**: Lists all parsed machines under `work/` (marked with `✓` when an AI report already exists).
- **Interactive DFIR Chat**: Multi-turn chat backed by DuckDB tools over `parsed_for_ia/` / `parsed_for_human/`, showing which tools were invoked per answer.
- **Full Multi-Agent Report**: Launches the 3-stage specialist pipeline with an optional analyst hypothesis and lets you download `dfir_ai_report.md`.

---

## 4. Running Tasks & Live Logs

<p align="center">
  <img src="../images/tasks_status.png" width="850" alt="Running Tasks Status">
</p>

- Displays active and queued Celery jobs with real-time progress bars parsed from worker output.
- **Logs**: Opens the **Live Logs** modal streaming `<task_id>_running.log` with an **Auto-scroll** toggle.
- **Delete**: Terminates an active/stuck task immediately (`SIGKILL`).

<p align="center">
  <img src="../images/log_viewer.png" width="750" alt="Live Logs Modal">
</p>

---

## 5. Collectors (ORC / UAC)

<p align="center">
  <img src="../images/download_orcx.png" width="850" alt="Collectors Download Page">
</p>

Provides direct download buttons (with live file sizes) for:
- **DFIR-ORC Classic (`DFIR-Orc.exe`)**
- **DFIR-ORC Offline (`DFIR-Orc_offline.exe`)**
- **DFIR-ORC WMemory (`DFIR-Orc_wmem.exe`)**
- **UAC Collector (`uac.zip`)**

Also includes tabs for PowerShell/CMD commands, Bulk Ingestion (`bulk_ingest/`), and collection best practices.

---

## 6. Users, API Keys & API Docs

<p align="center">
  <img src="../images/user_management.png" width="850" alt="Users and API Keys Management">
</p>

- **Users & API Keys (`/users`)**:
  - View your role and reveal/copy/regenerate/revoke your personal API key, with a ready-to-use `cURL` snippet.
  - Administrators can filter, add, edit (password, role, API key), and delete user accounts.
- **API Docs (`/api-docs`)**:
  - Searchable, categorized REST API documentation with a live cURL payload generator (`Windows ORC`, `Windows KAPE`, `Linux UAC`).
