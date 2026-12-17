from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacHistoryParser import UacHistoryParser


@register_pipeline(name="uac_history")
class UacHistoryPipeline(BaseArtefactPipeline):
    """
    Parses Linux user shell histories, login records (last, lastb, lastlog), and SSH authorized_keys.
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "shell_history": [
            r"/home/.*/\.(bash_history|zsh_history|sh_history)$",
            r"/root/\.(bash_history|zsh_history|sh_history)$",
        ],
        "user_artifacts": [
            r"/(home/[^/]+|root)/(\.lesshst|\.viminfo|\.python_history|\.mysql_history|\.psql_history|\.wget-hsts)$",
            r"/(home/[^/]+|root)/.*/recently-used\.xbel$",
        ],
        "last": [r"live_response/system/last\.txt$", r"live_response/system/lastb_-i\.txt$"],
        "lastlog": [r"live_response/system/lastlog\.txt$"],
        "authorized_keys": [r"/\.ssh/(authorized_keys|known_hosts)$"],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_hist_dir = self.context.parsed_dir / "user_history"
        self.parser = UacHistoryParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_HISTORY] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_hist_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_HISTORY] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
