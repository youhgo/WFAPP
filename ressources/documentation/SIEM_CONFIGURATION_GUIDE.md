# WFAPP - SIEM Configuration Guide

WFAPP streams parsed forensic artifacts and timelines to **Wazuh Indexer** or **Elasticsearch** using **Vector** (`wapp_vector`, configured in [dependencies/vector/vector.yaml](../../dependencies/vector/vector.yaml)).

---

## 1. Environment Variables (`.env`)

Configure your SIEM credentials in `.env` at the repository root (modify **values only**, not keys):

### Wazuh Indexer (Default Active Sink)
```env
WAZUH_HOST="https://wazuh.indexer"
WAZUH_PORT=9200
WAZUH_USER="admin"
WAZUH_PASSWD="SecretPassword"
WAZUH_TIMEOUT=120
WAZUH_MODE="streaming"
WAZUH_NBTHREAD=4
WAZUH_CHUNKSIZE=10000
WAZUH_VERIFYSSL=0
```

### Elasticsearch / ELK
```env
ELK_HOST="localhost"
ELK_PORT=9200
ELK_USER="elastic"
ELK_PASSWD="changeme"
ES_VERIFYSSL=0
ES_CHUNKSIZE=500
```

---

## 2. Connecting to a Dockerized SIEM

`docker-compose.yml` attaches `wapp_worker` and `wapp_vector` directly to the external Docker network `shared_sec_net`. If your Wazuh Indexer or Elasticsearch container runs on the same host:

```bash
docker network create shared_sec_net
docker compose up -d
```

Ensure your SIEM's Compose file also joins `shared_sec_net` so `wapp_vector` can resolve container hostnames (e.g. `https://wazuh.indexer`).

---

## 3. How Normalization & Vector Shipping Work

WFAPP separates **ECS normalization** (in Python workers) from **reliable log shipping** (in Vector):

1. **Worker Normalization (`elk_parsers` + `WazuhPostProcessor` / `ElkPostProcessor`)**:
   - Enabled pipelines register their output files in `context.siem_ingestion_files`.
   - When the `wazuh` (or `elk`) post-processor runs, it matches each file against `ELK_PROCESSORS_REGISTRY` (`APPEngine/WAPP_MODULE/parsers/elk_parsers/`):
     - `evtx_processor.py` -> Ogre `*.windows_events.jsonl`
     - `registry_processor.py` -> Ogre Registry Hives, `services_control_set`, `app_compat_cache`, `amcache_*`, `user_assist`, etc. (with `security_descriptor` blobs stripped)
     - `lnk_processor.py` -> Ogre `*.lnk.jsonl` & `*.jumplist.jsonl`
     - `prefetch_processor.py` -> Ogre `*.prefetch.jsonl`
     - `network_processor.py`, `processes_processor.py`, `disk_processor.py`, `systeminfo_processor.py` -> Complementary standalone & USN/MFT files
   - Normalized ECS JSON documents (`@timestamp` in UTC `...Z`, `wapp_info`, `_target_index`) are written to:
     - `parsed/siemIngestion/vector_export_wazuh.jsonl`
     - `parsed/siemIngestion/vector_export_elk.jsonl`
2. **Vector Shipping (`dependencies/vector/vector.yaml`)**:
   - Tails `siemIngestion` JSONL files and `parsed/timeline/*.timeline.csv` with automatic batching, retries, and checkpointing.
   - Parses `*.timeline.csv` in VRL (`parse_ogre_timeline` for Windows, `parse_uac_timeline` for Linux UAC with ISO8601 UTC `@timestamp` normalization).

---

## 4. Target Index Naming

Vector routes every document dynamically using `_target_index`:

| Source | Target Index Pattern |
| :--- | :--- |
| Windows Event Logs (Ogre) | `wapp_<case>_<machine>_evtx` |
| Windows Registry & Amcache (Ogre) | `wapp_<case>_<machine>_registry` |
| Windows LNK & JumpLists (Ogre) | `wapp_<case>_<machine>_lnk` |
| Windows Prefetch & Processes | `wapp_<case>_<machine>_processes` |
| Windows Network Artifacts | `wapp_<case>_<machine>_network` |
| Windows Disk / MFT / USN | `wapp_<case>_<machine>_disk` |
| Windows SystemInfo | `wapp_<case>_<machine>_system_info` |
| Windows Ogre Timeline (`ogre_timeline`) | `wapp_<case>_<machine>_timeline` |
| Linux UAC Timeline (`siem_timeline`) | `lapp_<case>_<machine>_timeline` |

*(Case and machine names are sanitized to lowercase alphanumeric characters and underscores.)*

---

## 5. Enabling Elasticsearch Sink / Disabling Console Logs

In [dependencies/vector/vector.yaml](../../dependencies/vector/vector.yaml):
- `wazuh_out` is active by default.
- To ship to **Elasticsearch**, uncomment `elk_files`, `parse_elk`, and `elasticsearch_out`.
- To reduce stdout noise during large ingestions, comment out `console_out`.
- Apply changes by restarting Vector:
  ```bash
  docker compose restart wapp_vector
  ```
