from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacJournaldParser import UacJournaldParser


@register_pipeline(name="uac_journald")
class UacJournaldPipeline(BaseArtefactPipeline):
    """
    Optionally parses binary systemd journal logs (/var/log/journal/*/*.journal) via journalctl,
    filtering warnings/errors and DFIR security services (auth, sudo, SSH, cron, containers, audit).
    """

    recommended = False
    importance = "Optional"
    speed = "Slow"
    DEFAULT_PATTERNS = {
        "journal": [r"\[root\]/var/log/journal/.*\.journal$"],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_logs_dir = self.context.parsed_dir / "logs"
        self.parser = UacJournaldParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_JOURNALD] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_logs_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_JOURNALD] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
