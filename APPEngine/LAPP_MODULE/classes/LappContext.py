import json
from datetime import datetime
from pathlib import Path

from .LoggerManager import LoggerManager


class LappContext:
    """Stocke la configuration globale, le logger et les chemins d'exécution pour LAPP."""

    def __init__(
        self,
        path_to_archive,
        output_directory,
        case_name,
        machine_name,
        separator,
        main_id,
        artefact_config,
        main_config,
    ):
        self.path_to_archive = Path(path_to_archive)
        self.output_directory = Path(output_directory)
        self.case_name = case_name
        self.machine_name = machine_name or "no_name"
        self.separator = separator
        self.main_id = main_id or self.machine_name

        # Dates & Dossiers de base
        self.current_date = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S")
        self.machine_working_folder_name = f"{self.machine_name}_{self.current_date}"
        self.case_work_dir = self.output_directory / self.case_name
        self.machine_working_folder_path = self.case_work_dir / self.machine_working_folder_name

        # Logs
        self.log_dir = self.output_directory / "execution_logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.running_log_file_path = self.log_dir / f"{self.main_id}_running.log"
        self.logger = LoggerManager("running", str(self.running_log_file_path), "INFO")

        # Dossiers d'extraction
        self.extracted_main_dir = self.machine_working_folder_path / "extracted"
        self.extracted_dir = self.extracted_main_dir / "extracted_raw"

        # Dossiers de parsing
        self.parsed_dir = self.machine_working_folder_path / "parsed"
        self.result_parsed_dir = self.parsed_dir / "parsed_for_human"
        self.timeline_dir = self.parsed_dir / "timeline"

        # Création de l'arborescence
        self._init_directories()

        module_config_dir = Path(__file__).resolve().parent.parent / "config"
        self.artefact_config = self._load_config(
            artefact_config,
            module_config_dir / "artefact_name_config.json",
            self._get_default_artefact_config(),
            "[ARTEFACT][CONFIG]",
        )
        self.main_config = self._load_config(
            main_config,
            module_config_dir / "parser_config.json",
            self._get_default_main_config(),
            "[PARSER][CONFIG]",
        )

        # Wazuh / SIEM & SystemInfo
        self.wazuh_importer_file_config = {"files": []}
        self.siem_ingestion_files = []
        self.system_info = {}

    def _init_directories(self):
        dirs_to_create = [
            self.case_work_dir,
            self.machine_working_folder_path,
            self.extracted_main_dir,
            self.extracted_dir,
            self.parsed_dir,
            self.result_parsed_dir,
            self.timeline_dir,
        ]
        for d in dirs_to_create:
            d.mkdir(parents=True, exist_ok=True)

    def _load_config(self, custom_config, file_path, default_config, log_header):
        base_config = default_config
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                self.logger.info(f"{log_header} Loading config from {file_path}", header="INFO")
                base_config = json.load(f)
        except Exception:
            self.logger.warning(f"{log_header} Error loading config from {file_path}, using embedded fallback", header="WARNING")

        if custom_config and isinstance(custom_config, dict):
            self.logger.info(f"{log_header} Custom config loaded", header="INFO")
            if isinstance(base_config, dict):
                merged = dict(base_config)
                merged.update(custom_config)
                return merged
            return custom_config
        return base_config

    def _get_default_artefact_config(self):
        return {
            "artefacts": {
                "bodyfile": {
                    "bodyfile": [r"^bodyfile\.txt$"]
                }
            }
        }

    def _get_default_main_config(self):
        return {
            "bodyfile": 1,
            "uac_systeminfo": 1,
            "uac_process": 1,
            "uac_network": 1,
            "uac_history": 1,
            "uac_logs": 1,
            "uac_journald": 0,
            "uac_persistence": 1,
            "uac_packages": 1,
            "uac_timeline": 1,
            "uac_ai_export": 1,
            "siem_timeline": 0,
            "wazuh": 0,
            "elk": 0,
        }
