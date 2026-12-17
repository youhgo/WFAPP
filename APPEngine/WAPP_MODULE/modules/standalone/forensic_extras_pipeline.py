import re
from pathlib import Path
from typing import Dict

from ...classes.BaseArtefactPipelines import BaseArtefactPipeline
from ...classes.BaseParser import CsvOutputSink
from ...classes.Registry import register_pipeline
from ...classes.WappContext import WappContext
from ...parsers.standalone.ForensicExtrasParser import ForensicExtrasParser


@register_pipeline(name="forensic_extras")
class ForensicExtrasPipeline(BaseArtefactPipeline):
    """
    Parses complementary high-value Windows forensic artifacts: KAPE $Extend/$J USN Journal,
    PowerShell PSReadLine ConsoleHost_history.txt, Windows Defender support logs,
    Scheduled Task XMLs, ORC EventConsumer.txt, and AD_computers.csv.
    """
    recommended = True
    importance = "Highly recommended"
    speed = "Fast"

    _ORC_SFX = r"(?:_\d+)?(?:_\{[a-fA-F0-9\-]+\})?(?:_?\.?data)?"
    DEFAULT_PATTERNS = {
        "forensic_extras": [
            rf"^\$J{_ORC_SFX}$",
            rf"ConsoleHost_history{_ORC_SFX}\.txt{_ORC_SFX}$",
            rf"(?:MPLog|MPDetection|MpCmdRun).*\.log{_ORC_SFX}$",
            rf"EventConsumer{_ORC_SFX}\.txt{_ORC_SFX}$",
            rf"AD_computers{_ORC_SFX}\.csv{_ORC_SFX}$",
        ]
    }

    def __init__(self, context: WappContext):
        super().__init__(context)
        self.parser = ForensicExtrasParser(self.logger, separator=self.context.separator)
        self.sinks: Dict[str, CsvOutputSink] = {}

    def _detect_category(self, file_path: Path) -> str:
        name = file_path.name
        name_lower = name.lower()
        parts_lower = [p.lower() for p in file_path.parts]

        if "ogre_results" in parts_lower:
            return ""
        if name == "$J" and "$extend" in parts_lower:
            return "usn_j"
        if re.match(r"^(?:.*_)?ConsoleHost_history(?:_\d+)?\.txt" + self._ORC_SFX + r"$", name, re.IGNORECASE):
            return "psreadline"
        if re.match(r"(?:^|_)(?:MPLog|MPDetection|MpCmdRun).*\.log" + self._ORC_SFX + r"$", name, re.IGNORECASE):
            return "defender_log"
        if re.match(r"(?:^|_)EventConsumer(?:_\d+)?\.txt" + self._ORC_SFX + r"$", name, re.IGNORECASE):
            return "wmi_consumer"
        if re.match(r"(?:^|_)AD_computers(?:_\d+)?\.csv" + self._ORC_SFX + r"$", name, re.IGNORECASE):
            return "ad_computers"
        if "tasks" in parts_lower and "system32" in parts_lower and not name_lower.endswith((".jsonl", ".csv", ".log", ".txt")):
            return "task_xml"
        return ""

    def can_process(self, file_path: Path) -> bool:
        return bool(self._detect_category(file_path))

    def process(self, file_path: Path):
        category = self._detect_category(file_path)
        if not category:
            return
        self.logger.info(f"[PIPELINE][FORENSIC_EXTRAS] Parsing {file_path.name} ({category})", header="START", indentation=1)
        try:
            for artifact_type, record in self.parser.parse(file_path, category=category):
                if artifact_type not in self.sinks:
                    csv_path = self.context.result_parsed_dir / f"{artifact_type}.csv"
                    self.sinks[artifact_type] = CsvOutputSink(csv_path, separator=self.context.separator)
                self.sinks[artifact_type].write_record(record)
        except Exception as e:
            self.logger.error(f"[PIPELINE][FORENSIC_EXTRAS] Error on {file_path.name}: {e}", header="ERROR", indentation=1)

    def finalize(self):
        for sink in self.sinks.values():
            sink.close()
        self.sinks.clear()
