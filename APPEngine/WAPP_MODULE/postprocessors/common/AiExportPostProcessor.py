import sys
from pathlib import Path

from ...classes.BasePostProcessor import BasePostProcessor
from ...classes.Registry import register_postprocessor


@register_postprocessor('ai_export')
class AiExportPostProcessor(BasePostProcessor):
    """
    Exports parsed artifacts and high-signal timeline events into parsed/parsed_for_ia/
    (normalized JSONL files + host_summary.json + schema_catalog.json + timeline_buckets.json)
    for optimal AI / DuckDB DFIR investigation.
    """
    recommended = True
    importance = "Recommended"
    speed = "Fast"

    priority = 10
    requires = []
    default_enabled = True

    def run(self) -> None:
        app_engine_root = str(Path(__file__).resolve().parents[3])
        if app_engine_root not in sys.path:
            sys.path.insert(0, app_engine_root)
        from ai_export import build_parsed_for_ia

        build_parsed_for_ia(
            self.context.machine_working_folder_path,
            separator=self.context.separator,
            logger=self.logger,
        )
