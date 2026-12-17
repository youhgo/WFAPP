from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacSystemInfoParser import UacSystemInfoParser


@register_pipeline(name="uac_systeminfo")
class UacSystemInfoPipeline(BaseArtefactPipeline):
    """
    Parses UAC Linux system metadata, users (/etc/passwd), and groups (/etc/group).
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "uname": [r"live_response/system/uname_-a\.txt$"],
        "uptime": [r"live_response/system/uptime_-s\.txt$"],
        "timedatectl": [r"live_response/system/timedatectl_status\.txt$"],
        "hostname": [r"live_response/network/hostname\.txt$", r"live_response/network/hostnamectl\.txt$"],
        "passwd": [r"\[root\]/etc/passwd$"],
        "group": [r"\[root\]/etc/group$"],
        "os_release": [r"\[root\]/etc/os-release$"],
        "env": [r"live_response/system/env\.txt$"],
        "sysctl": [r"live_response/system/sysctl_-a\.txt$"],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_sys_dir = self.context.parsed_dir / "system"
        self.parser = UacSystemInfoParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_SYSTEMINFO] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_sys_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_SYSTEMINFO] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
