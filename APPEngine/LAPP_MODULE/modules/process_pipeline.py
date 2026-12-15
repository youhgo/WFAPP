from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacProcessParser import UacProcessParser


@register_pipeline(name="uac_process")
class UacProcessPipeline(BaseArtefactPipeline):
    """
    Parses UAC running process listings (ps) and executable MD5/SHA1 hashes.
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "ps_lstart": [r"live_response/process/ps_-axo_pid_user_lstart_args\.txt$"],
        "ps_ef": [r"live_response/process/ps_-ef\.txt$"],
        "hashes": [
            r"hash_executables/hash_executables\.(md5|sha1|sha256)$",
            r"live_response/process/hash_running_processes\.(md5|sha1|sha256)$",
        ],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_proc_dir = self.context.parsed_dir / "process"
        self.parser = UacProcessParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_PROCESS] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_proc_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_PROCESS] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
