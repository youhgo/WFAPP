from pathlib import Path
from typing import Dict

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.BaseParser import CsvOutputSink
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.BodyFileParser import BodyfileParser


@register_pipeline(name="bodyfile")
class BodyFilePipeline(BaseArtefactPipeline):
    """
    Parses UAC bodyfile.txt into a chronologically sorted MACB timeline CSV.
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "bodyfile": [r"^bodyfile\.txt$"]
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.parser = BodyfileParser(self.logger, separator=self.context.separator)
        self.sinks: Dict[str, CsvOutputSink] = {}

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][BODYFILE] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            for artifact_type, record in self.parser.parse(file_path):
                if artifact_type not in self.sinks:
                    csv_path = self.context.result_parsed_dir / f"{artifact_type}.csv"
                    self.sinks[artifact_type] = CsvOutputSink(csv_path, separator=self.context.separator)
                self.sinks[artifact_type].write_record(record)
            self.logger.info(f"[PIPELINE][BODYFILE] Succès pour {file_path.name}", header="FINISHED", indentation=1)
        except Exception as e:
            self.logger.error(f"[PIPELINE][BODYFILE] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)

    def finalize(self):
        for sink in self.sinks.values():
            sink.close()
        self.sinks.clear()
