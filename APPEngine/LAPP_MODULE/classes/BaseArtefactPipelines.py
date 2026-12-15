import re
import shutil
import traceback
from pathlib import Path
from typing import Dict, List

from .BaseParser import BaseParser, CsvOutputSink
from .LappContext import LappContext


class BaseArtefactPipeline:
    """Classe de base pour tous les pipelines d'artefacts Linux/UAC."""

    DEFAULT_PATTERNS: Dict[str, List[str]] = {}

    def __init__(self, context: LappContext):
        self.context = context
        self.logger = context.logger
        self.sinks: Dict[str, CsvOutputSink] = {}

    def get_regex_patterns(self) -> list:
        """
        Return regex patterns from artefact_config if configured for this pipeline,
        falling back to DEFAULT_PATTERNS.
        """
        pipeline_name = getattr(self, "__pipeline_name__", None)
        artefacts_cfg = self.context.artefact_config.get("artefacts", {})

        patterns = []
        if pipeline_name and pipeline_name in artefacts_cfg:
            for v in artefacts_cfg[pipeline_name].values():
                patterns.extend(v if isinstance(v, list) else [v])
        elif self.DEFAULT_PATTERNS:
            for v in self.DEFAULT_PATTERNS.values():
                patterns.extend(v if isinstance(v, list) else [v])
        return patterns

    @staticmethod
    def _match_pattern(pattern: str, file_path: Path) -> bool:
        """Match against POSIX path if pattern contains '/', else against filename."""
        target = file_path.as_posix() if "/" in pattern else file_path.name
        return re.search(pattern, target, re.IGNORECASE) is not None

    def can_process(self, file_path: Path) -> bool:
        for pattern in self.get_regex_patterns():
            if self._match_pattern(pattern, file_path):
                return True
        return False

    def _matches_category(self, file_path: Path, category_key: str) -> bool:
        pipeline_name = getattr(self, "__pipeline_name__", None)
        artefacts_cfg = self.context.artefact_config.get("artefacts", {})
        patterns = []
        if pipeline_name and pipeline_name in artefacts_cfg:
            patterns = artefacts_cfg[pipeline_name].get(category_key, [])
        if not patterns and self.DEFAULT_PATTERNS:
            patterns = self.DEFAULT_PATTERNS.get(category_key, [])
        for p in patterns:
            if self._match_pattern(p, file_path):
                return True
        return False

    def process(self, file_path: Path):
        raise NotImplementedError

    def copy_raw_artefact(self, file_path: Path, out_dir: Path):
        """Copy raw artifact file into a centralized output folder, handling name collisions."""
        out_dir.mkdir(parents=True, exist_ok=True)
        dest_file = out_dir / file_path.name

        counter = 1
        while dest_file.exists():
            if dest_file.stat().st_size == file_path.stat().st_size:
                return
            dest_file = out_dir / f"{file_path.stem}_{counter}{file_path.suffix}"
            counter += 1

        try:
            shutil.copy2(file_path, dest_file)
            self.logger.info(f"[PIPELINE][COPY] {file_path.name} copié.", header="INFO", indentation=2)
        except Exception:
            self.logger.error(
                f"[PIPELINE][COPY] Erreur copie de {file_path.name}: {traceback.format_exc()}",
                header="ERROR",
                indentation=1,
            )

    def run_parser_to_csv(self, parser: BaseParser, file_path: Path, raw_dir: Path = None):
        """Run a BaseParser on file_path and route yielded records to CsvOutputSink by artifact_type."""
        if raw_dir is not None:
            self.copy_raw_artefact(file_path, raw_dir)

        for artifact_type, record in parser.parse(file_path):
            if artifact_type not in self.sinks:
                csv_path = self.context.result_parsed_dir / f"{artifact_type}.csv"
                self.sinks[artifact_type] = CsvOutputSink(csv_path, separator=self.context.separator)
            self.sinks[artifact_type].write_record(record)

    def finalize(self):
        """Appelé une fois que tous les fichiers ont été parcourus."""
        for sink in self.sinks.values():
            sink.close()
        self.sinks.clear()
