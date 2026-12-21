# WFAPP Developer and Plugin Guide

WFAPP is built on an extensible plugin architecture. Both **Windows (`APPEngine/WAPP_MODULE/`)** and **Linux (`APPEngine/LAPP_MODULE/`)** engines discover preprocessors, parsers, pipelines, and postprocessors dynamically at runtime.

---

## 1. Module Directory Layout

### Windows Engine (`APPEngine/WAPP_MODULE/`)
- `preprocessors/`: Run before parsing (`ExtractPreProcessor`, `RestorePreProcessor`, `OgrePreProcessor`, `RenamePreProcessor`, `CleanRegexPreProcessor`).
- `modules/ogre/`: Pipelines for DFIR-Ogre JSONL outputs (`ogre_evtx`, `ogre_hive`, `ogre_mft`, `ogre_disk`, `ogre_process`, `ogre_lnk`, `ogre_prefetch`, `ogre_srum`, `ogre_webhistory`, `ogre_systeminfo`, `ogre_generic`).
- `modules/standalone/`: Complementary parsers for raw text/CSV artifacts (`process`, `network`, `system_info`, `scripts`).
- `parsers/ogre/` & `parsers/standalone/`: Streaming (`yield`) parsers returning `(artifact_type, record)` tuples.
- `parsers/elk_parsers/`: ECS normalizers registered via `@register_elk_processor("<category>")` for Vector SIEM export (`WazuhPostProcessor` / `ElkPostProcessor`).
- `postprocessors/common/`: `CreateTimelinePostProcessor` (`small_timeline.csv`), `CleanDuplicatesPostProcessor`, `AiExportPostProcessor` (`parsed_for_ia/`).
- `postprocessors/ogre/`: `OgreTimelinePostProcessor` (`dfir-ogre timeline`, ORC-only).
- `postprocessors/siem/`: `WazuhPostProcessor`, `ElkPostProcessor`.

### Linux Engine (`APPEngine/LAPP_MODULE/`)
- `modules/`: UAC pipelines (`bodyfile`, `uac_systeminfo`, `uac_process`, `uac_network`, `uac_history`, `uac_logs`, `uac_persistence`, `uac_packages`).
- `parsers/`: Streaming parsers for UAC outputs.
- `postprocessors/`: `UacTimelineBuilder` (copies `live_response/`, builds unified timeline CSV, and exports `*.timeline.csv` for SIEM), plus `APPEngine/ai_export.py` integration (`uac_ai_export`).

### AI Analysis Engine (`AIEngine/`)
- Runs independently of `APPEngine` (either via Celery worker `tasks.py` on `queue="ai"` or standalone via `server.py` / `cli.py` / `mcp_server.py`). See [AIEngine/README.md](../../AIEngine/README.md).

---

## 2. Creating a New Parser

Create a class inheriting from `BaseParser` and implement a streaming `parse(self, input_path: Path)` generator:

```python
import csv
from pathlib import Path
from typing import Generator, Any, Dict, Tuple
from ...classes.BaseParser import BaseParser

class MyNewParser(BaseParser):
    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, 'r', encoding='utf-8', errors='ignore') as f:
            for row in csv.DictReader(f):
                yield "my_custom_artifact", {
                    "Date": row.get("timestamp"),
                    "User": row.get("username"),
                    "Action": "Custom Action",
                }
```

---

## 3. Creating a New Pipeline

Create a pipeline inheriting from `BaseArtefactPipeline` decorated with `@register_pipeline(name="...")`:

```python
from pathlib import Path
from ...classes.BaseArtefactPipelines import BaseArtefactPipeline
from ...classes.WappContext import WappContext
from ...classes.Registry import register_pipeline
from ...classes.BaseParser import CsvOutputSink
from ...parsers.standalone.MyNewParser import MyNewParser

@register_pipeline(name="my_new_artefact")
class MyNewPipeline(BaseArtefactPipeline):
    """
    Parses custom artifact files and exports normalized triage CSVs.
    """
    recommended = True
    importance = "Recommended"
    speed = "Fast"

    DEFAULT_PATTERNS = {
        "my_new_artefact": [r".*my_artifact\.csv$"]
    }

    def __init__(self, context: WappContext):
        super().__init__(context)
        self.parser = MyNewParser(separator=self.context.separator)
        self.sinks = {}

    def process(self, file_path: Path):
        # Optional: register file for ELK/Wazuh elk_parsers normalization
        # self.context.siem_ingestion_files.append(str(file_path))
        for artifact_type, record in self.parser.parse(file_path):
            if artifact_type not in self.sinks:
                csv_path = self.context.result_parsed_dir / f"{artifact_type}.csv"
                self.sinks[artifact_type] = CsvOutputSink(csv_path, separator=self.context.separator)
            self.sinks[artifact_type].write_record(record)

    def finalize(self):
        for sink in self.sinks.values():
            sink.close()
        self.sinks.clear()
```

---

## 4. GUI Discovery, Hidden Modules & Tooltips

The Flask API (`/api/pipelines` in `api/api_views.py`) scans plugin files using Python's `ast` module **without importing worker dependencies**:

- **Class Docstring**: Automatically returned as the module `description` for GUI hover tooltips.
- **`recommended = True | False`**: Controls default toggle state.
- **`importance` & `speed`**: Metadata surfaced in API responses and tooltips.
- **`hidden = True`**: Hides mandatory background modules (such as `extract`, `ogre_preprocessor`, `ogre_generic`, `clean_regex`) from `/api/pipelines` and the Web GUI while keeping them active via `default_enabled = True` (and server-side enforcement in `api/api_parse.py`).

If you add a new plugin, `/api/pipelines` picks it up automatically; you can also add friendly display titles/tooltips in `MODULE_META` inside [OgreUploadForm.vue](../../frontend/src/components/OgreUploadForm.vue) or `UAC_META` inside [LinuxUploadForm.vue](../../frontend/src/components/LinuxUploadForm.vue).

---

## 5. Adding an ELK/Wazuh SIEM Normalizer (`elk_parsers`)

To ship a new JSONL/CSV artifact through Vector:
1. Create a class inheriting from `BaseFileProcessor` in `APPEngine/WAPP_MODULE/parsers/elk_parsers/`.
2. Decorate it with `@register_elk_processor("<index_category>")` (target index becomes `wapp_<case>_<machine>_<index_category>`).
3. Define `DEFAULT_PATTERNS` matching the filename added to `self.context.siem_ingestion_files`.
4. Implement `process_file(self, filepath: str, **kwargs)` yielding `(doc_dict, "<index_category>")` with a UTC ISO8601 `@timestamp` (`...Z`) and `self.inject_wapp_info(doc)`.

---

## 6. Output Sinks (`BaseParser.py`)

Always use the built-in streaming sinks instead of raw file writes:
- **`CsvOutputSink`**: Writes dictionaries into pipe-separated (`|`) CSVs with automatic header handling.
- **`JsonlOutputSink`**: Writes nested dictionaries as JSON Lines.
- **`TextOutputSink`**: Streams plain-text lines to disk.
