from pathlib import Path

from ...classes.BaseArtefactPipelines import BaseArtefactPipeline
from ...classes.WappContext import WappContext
from ...classes.Registry import register_pipeline

@register_pipeline(name="scripts")
class ScriptPipeline(BaseArtefactPipeline):
    """
    Parses scripts and associated executions.
    """
    recommended = True
    importance = "Highly recommended"
    speed = "Fast"
    _ORC_SFX = r"(?:\.\d+|_\d+)?(?:_\{[a-fA-F0-9\-]+\})?(?:_?\.?data)?"
    DEFAULT_PATTERNS = {
        "batch": [
            rf"\.bat{_ORC_SFX}$",
            rf"\.cmd{_ORC_SFX}$"
        ],
        "powershell": [
            rf"\.ps1{_ORC_SFX}$",
            rf"\.psm1{_ORC_SFX}$",
            rf"\.psd1{_ORC_SFX}$",
            rf"\.ps1xml{_ORC_SFX}$",
            rf"\.psc1{_ORC_SFX}$"
        ],
        "vbscript": [
            rf"\.vbs{_ORC_SFX}$",
            rf"\.vbe{_ORC_SFX}$"
        ],
        "jscript": [
            rf"\.js{_ORC_SFX}$",
            rf"\.jse{_ORC_SFX}$"
        ],
        "wsh": [
            rf"\.wsf{_ORC_SFX}$",
            rf"\.wsh{_ORC_SFX}$"
        ],
        "hta": [
            rf"\.hta{_ORC_SFX}$"
        ],
        "wsc": [
            rf"\.sct{_ORC_SFX}$"
        ],
        "shortcut_ms": [
            rf"\.settingcontent-ms{_ORC_SFX}$"
        ],
        "scf": [
            rf"\.scf{_ORC_SFX}$"
        ],
        "webshell": [
            rf"\.php{_ORC_SFX}$",
            rf"\.asp{_ORC_SFX}$",
            rf"\.aspx{_ORC_SFX}$",
            rf"\.jsp{_ORC_SFX}$",
            rf"\.cfm{_ORC_SFX}$",
            rf"\.ashx{_ORC_SFX}$",
            rf"\.asmx{_ORC_SFX}$"
        ],
        "python": [
            rf"\.py{_ORC_SFX}$",
            rf"\.pyw{_ORC_SFX}$"
        ],
        "perl": [
            rf"\.pl{_ORC_SFX}$"
        ],
        "ruby": [
            rf"\.rb{_ORC_SFX}$"
        ],
        "shell": [
            rf"\.sh{_ORC_SFX}$",
            rf"\.bash{_ORC_SFX}$",
            rf"\.zsh{_ORC_SFX}$",
            rf"\.ksh{_ORC_SFX}$",
            rf"\.csh{_ORC_SFX}$"
        ],
        "installer_config": [
            rf"\.inf{_ORC_SFX}$",
            rf"\.reg{_ORC_SFX}$"
        ],
        "office_macro": [
            rf"\.docm{_ORC_SFX}$",
            rf"\.xlsm{_ORC_SFX}$",
            rf"\.pptm{_ORC_SFX}$",
            rf"\.docb{_ORC_SFX}$"
        ],
        "chm": [
            rf"\.chm{_ORC_SFX}$"
        ],
        "jar": [
            rf"\.jar{_ORC_SFX}$"
        ]
    }

    CATEGORY_TO_FOLDER = {
        "batch": "bat",
        "powershell": "powershell",
        "vbscript": "vbs",
        "jscript": "jscript",
        "wsh": "wsh",
        "hta": "hta",
        "wsc": "wsc",
        "shortcut_ms": "shortcut_ms",
        "scf": "scf",
        "webshell": "webshell",
        "python": "python",
        "perl": "perl",
        "ruby": "ruby",
        "shell": "shell",
        "installer_config": "installer_config",
        "office_macro": "office_macro",
        "chm": "chm",
        "jar": "jar"
    }

    def __init__(self, context: WappContext):
        super().__init__(context)
        self.out_script_dir = self.context.parsed_dir / "scripts"
        self.out_dir = self.context.result_parsed_dir
        self.out_script_dir.mkdir(parents=True, exist_ok=True)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][SCRIPT] Processing {file_path.name}", header="START", indentation=1)
        try:
            if not self.can_process(file_path):
                return
                
            for category, folder in self.CATEGORY_TO_FOLDER.items():
                if self._matches_category(file_path.name, category):
                    dest_dir = self.out_script_dir / folder
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    self.copy_raw_artefact(file_path, dest_dir)
                    break
                
            self.logger.info(f"[PIPELINE][SCRIPT] Success", header="FINISHED", indentation=1)
        except Exception as e:
            self.logger.error(f"[PIPELINE][SCRIPT] Error on {file_path.name}: {e}", header="ERROR", indentation=1)
