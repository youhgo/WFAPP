from pathlib import Path
from typing import Dict

from ...classes.BaseArtefactPipelines import BaseArtefactPipeline
from ...classes.WappContext import WappContext
from ...classes.Registry import register_pipeline
from ...classes.BaseParser import CsvOutputSink
from ...parsers.ogre.OgreMftParser import OgreMftParser

@register_pipeline(name="ogre_mft")
class OgreMftPipeline(BaseArtefactPipeline):
    """
    Parses DFIR-Ogre MFT/NTFSInfo output files into MACB timeline CSVs.
    """
    recommended = True
    importance = "Highly recommended"
    speed = "Fast"
    DEFAULT_PATTERNS = {
        "ogre_mft": [
            r".*\.mft\.csv$",
            r".*\.ntfsinfo\.jsonl$",
            r".*\.i30info\.jsonl$",
            r".*\.mft\.jsonl$",
        ]
    }

    def __init__(self, context: WappContext):
        super().__init__(context)
        self.parser = OgreMftParser(separator=self.context.separator)
        self.sinks: Dict[str, CsvOutputSink] = {}
        self.processed_mft_bases = set()
        

    def process(self, file_path: Path):
        name_low = file_path.name.lower()
        for ext in (".mft.csv", ".mft.jsonl"):
            if name_low.endswith(ext):
                base_key = name_low[: -len(ext)]
                if base_key in self.processed_mft_bases:
                    self.logger.info(
                        f"[PIPELINE][OGRE_MFT] Skipping {file_path.name} (already processed from companion MFT file)",
                        header="INFO",
                        indentation=1,
                    )
                    return
                self.processed_mft_bases.add(base_key)
                break

        self.logger.info(f"[PIPELINE][OGRE_MFT] Processing {file_path.name}", header="START", indentation=1)
        try:
            
            self.context.siem_ingestion_files.append(str(file_path))
            self.context.wazuh_importer_file_config["files"].append({"path": str(file_path), "type": "mft"})

            for artifact_type, record in self.parser.parse(file_path):
                if artifact_type not in self.sinks:
                    csv_path = self.context.result_parsed_dir / f"{artifact_type}.csv"
                    self.sinks[artifact_type] = CsvOutputSink(csv_path, separator=self.context.separator)
                
                self.sinks[artifact_type].write_record(record)
                
            self.logger.info(f"[PIPELINE][OGRE_MFT] Success for {file_path.name}", header="FINISHED", indentation=1)
        except Exception as e:
            self.logger.error(f"[PIPELINE][OGRE_MFT] Error on {file_path.name}: {e}", header="ERROR", indentation=1)

    def finalize(self):
        for sink in self.sinks.values():
            sink.close()
        self.sinks.clear()
