from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacLogParser import UacLogParser


@register_pipeline(name="uac_logs")
class UacLogsPipeline(BaseArtefactPipeline):
    """
    Parses forensic Linux logs from /var/log (auth.log, syslog, kern.log, dpkg, apt,
    unattended-upgrades, alternatives, apport, cups, cloud-init, wtmp/btmp/utmp).
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "auth_log": [r"\[root\]/var/log/(auth\.log|secure)(\.\d+)?(\.gz)?$"],
        "syslog": [r"\[root\]/var/log/(syslog|messages)(\.\d+)?(\.gz)?$"],
        "kern_log": [r"\[root\]/var/log/kern\.log(\.\d+)?(\.gz)?$"],
        "dpkg_log": [
            r"\[root\]/var/log/dpkg\.log(\.\d+)?(\.gz)?$",
            r"\[root\]/var/log/unattended-upgrades/unattended-upgrades-dpkg\.log(\.\d+)?(\.gz)?$",
        ],
        "apt_history": [r"\[root\]/var/log/apt/history\.log(\.\d+)?(\.gz)?$"],
        "unattended_upgrades": [r"\[root\]/var/log/unattended-upgrades/unattended-upgrades\.log(\.\d+)?(\.gz)?$"],
        "alternatives": [r"\[root\]/var/log/alternatives\.log(\.\d+)?(\.gz)?$"],
        "apport": [r"\[root\]/var/log/apport\.log(\.\d+)?(\.gz)?$"],
        "cups_access": [r"\[root\]/var/log/cups/access_log(\.\d+)?(\.gz)?$"],
        "cloud_init": [r"\[root\]/var/log/cloud-init\.log(\.\d+)?(\.gz)?$"],
        "audit_log": [r"\[root\]/var/log/audit/audit\.log(\.\d+)?(\.gz)?$"],
        "utmp_wtmp": [r"\[root\]/var/log/(wtmp|btmp|utmp)(\.\d+)?$"],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_logs_dir = self.context.parsed_dir / "logs"
        self.parser = UacLogParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_LOGS] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_logs_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_LOGS] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
