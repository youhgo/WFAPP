<p align="center">
 <img src="./ressources/images/app.logo.jpeg" width="600" height="600" alt="APP System Architecture">
</p>

# WFAPP - Windows & Linux Forensic Artifacts Parser Pipeline

![Python Version](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Supported-blue?logo=docker&logoColor=white)
![Wazuh Ready](https://img.shields.io/badge/SIEM-Wazuh%20%7C%20ELK%20via%20Vector-orange)
![License](https://img.shields.io/badge/License-Apache%202.0-blue)

WFAPP is a modular, streaming forensic pipeline designed to extract, parse, and normalize **Windows** (DFIR-ORC & KAPE) and **Linux/Unix** (UAC) collections. It orchestrates **DFIR-Ogre** (`folder` mode) alongside complementary triage parsers and **Vector** to produce human-readable CSVs (`parsed_for_human/`), AI-ready normalized bundles (`parsed_for_ia/`), unified timelines, and SIEM-ready ECS JSONL streams.

> **Disclaimer:** This tool is intended for isolated DFIR labs and internal incident response infrastructure. Do **not** expose the API or Web UI directly to the public internet.

---

## Documentation

- [Installation Guide](ressources/documentation/INSTALLATION_GUIDE.md)
- [DFIR-ORC Configuration Guide](ressources/documentation/ORC_CONFIGURATION_GUIDE.md)
- [Web GUI Guide](ressources/documentation/GUI_GUIDE.md)
- [API Guide](ressources/documentation/API_GUIDE.md)
- [Results Architecture Guide](ressources/documentation/RESULTS_GUIDE.md)
- [SIEM Configuration Guide](ressources/documentation/SIEM_CONFIGURATION_GUIDE.md)
- [Developer & Plugin Guide](ressources/documentation/DEVELOPER_GUIDE.md)
- [DFIR AI Engine Guide (Integrated & Standalone)](AIEngine/README.md)

---

## Key Features

- **Windows Engine (`WAPP_MODULE`) — DFIR-ORC & KAPE**:
  - Full archive decompression into organized subfolders under `extracted/extracted_raw/` (intermediate `.7z`/`.zip` containers cleaned automatically, raw artifacts preserved).
  - Native **DFIR-Ogre (`dfir-ogre folder`)** execution using `ogre.yaml` (ORC), `ogre_kape.yaml` (KAPE/raw folders), or an uploaded custom YAML configuration.
  - Password-protected archive support (`archive_password`, defaulting to `avproof`).
  - Specialized Ogre pipelines (`ogre_evtx`, `ogre_hive`, `ogre_mft`, `ogre_disk`, `ogre_process`, `ogre_lnk`, `ogre_prefetch`, `ogre_srum`, `ogre_webhistory`, `ogre_systeminfo`, `ogre_generic`) plus complementary standalone parsers (`process` including `Listdlls`/`Handle`/`PsService`, `network`, `system_info`, `scripts`, `forensic_extras` for KAPE `$J`, Defender `MPLog`/`MPDetection`, Task XML, PowerShell `ConsoleHost_history`, WMI `EventConsumer`, `AD_computers`).
  - Unified `small_timeline.csv` (`create_timeline`) merging all timestamped CSVs in `parsed_for_human/` with an `ArtifactType` column, plus ORC-only `dfir-ogre timeline` (`ogre_timeline`).
- **Linux/Unix Engine (`LAPP_MODULE`) — UAC**:
  - Parses **UAC (Unix-like Artifacts Collector)** archives (`.tar.gz`, `.tgz`, `.tar`, `.zip`).
  - Modules for `bodyfile` (chronologically sorted MACB CSV), `uac_systeminfo` (`env.txt`, `sysctl_-a.txt`, `passwd`/`group`), `uac_process`, `uac_network` (`ss`, `lsof`, `ip addr/route/neighbor`, `iptables`/`nftables`/`ufw`, `/etc/hosts`), `uac_history` (shell histories, `last`/`lastb`/`lastlog`, SSH `authorized_keys`/`known_hosts`, dotfiles, `recently-used.xbel`), `uac_logs` (`/var/log/*` including `audit.log`), `uac_journald` (optional binary systemd `.journal`), `uac_persistence` (systemd, cron/at, shell profiles, SSH/PAM/sudo, kernel modules/`lsmod`, eBPF/`bpftool`, hidden PIDs, `core_pattern`, udev, `ld.so.preload`, XDG autostart, container/package hooks), and `uac_packages`.
  - Copies `live_response/` to `parsed/live_response/`, builds a unified chronological timeline (`uac_timeline`), and optionally exports `*.timeline.csv` (`siem_timeline`) for Vector shipping.
- **AI-Optimized Export (`parsed_for_ia/`) & Multi-Agent DFIR Engine (`AIEngine`)**:
  - `ai_export` / `uac_ai_export` automatically generates `parsed/parsed_for_ia/` (`host_summary.json`, `schema_catalog.json`, `timeline_buckets.json`, `high_signal_timeline.jsonl`, normalized `artifacts/*.jsonl`) for fast SQL/DuckDB analysis without duplicating >20 MB bulk CSVs (`$MFT`, `Hive`, `Syslog`, `Journald`, `Bodyfile`).
  - **Optional DFIR AI Engine (`AIEngine/`)**: Runs 4 specialist agents in parallel (*Triage*, *Persistence*, *Execution*, *Auth & Network*), a *Timeline Pivot Agent*, and a Coordinator generating `parsed/ai_report/dfir_ai_report.{md,json}`, plus an interactive DuckDB-backed DFIR chat.
  - Works with any OpenAI-compatible LLM (offline Ollama/vLLM/LM Studio or cloud APIs) and can run embedded (`wapp_ai`) or **100% standalone** on a remote GPU server over NFS/SMB (Web UI, CLI, OpenAI `/v1`, MCP, OpenAPI Tools).
- **Optional SIEM Streaming via Vector (`wapp_vector`)**:
  - Selectable during installation (`COMPOSE_PROFILES="vector"` / `"ai"` in `.env`).
  - `elk_parsers` normalize Windows Ogre & standalone artifacts (`evtx`, `registry`, `lnk`, `processes`, `network`, `disk`, `system_info`) into ECS JSONL (`parsed/siemIngestion/vector_export_wazuh.jsonl` / `vector_export_elk.jsonl`).
  - Vector tails `siemIngestion/*.jsonl` and `parsed/timeline/*.timeline.csv` and ships events to Wazuh Indexer / Elasticsearch (`wapp_<case>_<machine>_<category>` and `lapp_<case>_<machine>_timeline`).
- **Plug & Play, Low Memory Footprint**:
  - Dynamic runtime discovery of preprocessors, pipelines, and postprocessors with `yield`-based streaming parsers (`CsvOutputSink`, `JsonlOutputSink`, `TextOutputSink`).
- **Modern Vue 3 Web UI + Built-in API Docs**:
  - Dedicated tabs for **Windows (DFIR-ORC / KAPE)** and **Linux (UAC)**, floating non-overlapping parser tooltips, collector downloads (`DFIR-Orc*.exe` & `uac.zip`), live task/log viewer, user/API key management, and an interactive **API Docs** page (`/api-docs`).

---

## Supported Artifacts

| Platform | Collection Format | Key Artifacts Parsed |
| :--- | :--- | :--- |
| **Windows** | DFIR-ORC (`.7z`/`.zip`), KAPE / Raw Folder | EVTX, Registry Hives & Amcache (including values), `$MFT` (MACB), `$UsnJrnl` & VSS, Prefetch, LNK & JumpLists, SRUM, Web History, Autoruns, Netstat/Tcpvcon, SystemInfo, Scheduled Tasks |
| **Linux / Unix** | UAC (`.tar.gz`, `.tgz`, `.tar`, `.zip`) | `bodyfile.txt` (MACB), `/var/log/*` (`auth.log`, `syslog`, `kern.log`, `audit.log`, `wtmp`/`btmp`, `dpkg`/`apt`), optional `journald` (`*.journal`), Persistence (`systemd`, `cron`, `at`, shell RC, SSH/PAM/sudo, LKM/`lsmod`, eBPF, hidden PIDs, `core_pattern`, `udev`, `ld.so.preload`, XDG), Shell Histories & `known_hosts`, Network (`ss`, `lsof`, `ip`, firewall), Processes, `env`/`sysctl`, Packages & `live_response/` |

See [Results Architecture Guide](ressources/documentation/RESULTS_GUIDE.md) for full output directory layouts.

---

## Installation & Usage

### 1. Requirements
- Docker & Docker Compose plugin (`docker compose`)
- Python 3.12 (handled inside containers)

### 2. Automated Installation (Recommended)
```bash
git clone https://github.com/youhgo/WFAPP.git
cd WFAPP
sudo ./install.sh
```

### 3. Manual Configuration
```bash
cp .env.exemple .env
docker network create shared_sec_net
docker compose up --build -d
```

See [INSTALLATION_GUIDE.md](ressources/documentation/INSTALLATION_GUIDE.md), [GUI_GUIDE.md](ressources/documentation/GUI_GUIDE.md), and [API_GUIDE.md](ressources/documentation/API_GUIDE.md) for detailed instructions.

---

## Architecture & How It Works

```text
APPEngine/
├── ai_export.py                    # Generates parsed/parsed_for_ia/ (DuckDB/AI bundle) for WAPP & LAPP
├── tasks.py                        # Celery entrypoints (parse_orc / parse_uac)
├── WAPP_MODULE/
│   ├── WindowsForensicArtefactParser.py
│   ├── preprocessors/              # ExtractPreProcessor, RestorePreProcessor, OgrePreProcessor, RenamePreProcessor, CleanRegexPreProcessor
│   ├── modules/
│   │   ├── ogre/                   # ogre_evtx, ogre_hive, ogre_mft, ogre_disk, ogre_process, ogre_lnk, ogre_prefetch, ogre_srum, ogre_webhistory, ogre_systeminfo, ogre_pipeline
│   │   └── standalone/             # process, network, system_info, scripts, forensic_extras
│   ├── parsers/
│   │   ├── ogre/                   # Streaming JSONL -> CSV parsers for DFIR-Ogre outputs
│   │   ├── standalone/             # Network, Process, SystemInfo, ForensicExtras raw parsers
│   │   └── elk_parsers/            # ECS normalizers for SIEM shipping (evtx, registry, lnk, prefetch, network, disk, processes, systeminfo)
│   └── postprocessors/
│       ├── common/                 # CreateTimelinePostProcessor (small_timeline.csv), CleanDuplicatesPostProcessor, AiExportPostProcessor
│       ├── ogre/                   # OgreTimelinePostProcessor (ORC-only dfir-ogre timeline)
│       └── siem/                   # WazuhPostProcessor, ElkPostProcessor
└── LAPP_MODULE/
    ├── LinuxForensicArtefactParser.py
    ├── modules/                    # bodyfile, uac_systeminfo, uac_process, uac_network, uac_history, uac_logs, uac_persistence, uac_packages
    ├── parsers/                    # Streaming UAC parsers
    └── postprocessors/             # UacTimelineBuilder (unified timeline + *.timeline.csv SIEM export)
```

```text
AIEngine/                           # Optional & standalone-capable Multi-Agent DFIR Engine
├── agents.py / agent_runner.py     # 3-stage specialist orchestrator & tool-calling loop
├── dfir_tools.py                   # Read-only DuckDB / JSONL / CSV analytical toolbox
├── llm_client.py                   # OpenAI-compatible HTTP client (Ollama, vLLM, Gemini, OpenAI)
├── tasks.py                        # Celery worker (queue="ai") for integrated WFAPP mode
└── server.py / cli.py / mcp_server.py # Standalone Web UI, CLI, OpenAI /v1 & MCP/OpenAPI server
```

---

## Bulk Ingestion (Hot-Folder)

WFAPP includes an automated **Hot-Folder Watcher** (`wapp_watcher`) that bypasses the Web API and Traefik reverse-proxy for high-volume DFIR ingestion.

1. Configure `BULK_DEPOT_FOLDER_PATH` (or `BULK_HOST_PATH`) in `.env`.
2. Drop archives into `bulk_ingest/<CASE_NAME>/<archive>` (or directly into `bulk_ingest/` for `BULK_DEFAULT_CASE`).
3. `wapp_watcher` waits for transfer stability, archives the processed input under `_processed/`, and queues Celery tasks directly.

Manual scan via CLI (`wfapp.sh`):
```bash
./wfapp.sh ingest
./wfapp.sh ingest -c "My_Custom_Case"
./wfapp.sh ingest --dry-run
```

---

## Core Open-Source Tools

- [DFIR-Ogre](https://github.com/ANSSI-FR/dfir-ogre) & [dfir-ogre-plugin-windows](https://github.com/ANSSI-FR/dfir-ogre-plugin-windows) (ANSSI)
- [DFIR-ORC](https://github.com/DFIR-ORC) (ANSSI)
- [UAC (Unix-like Artifacts Collector)](https://github.com/tclahr/uac)
- [Vector](https://vector.dev/) (SIEM streaming pipeline)
