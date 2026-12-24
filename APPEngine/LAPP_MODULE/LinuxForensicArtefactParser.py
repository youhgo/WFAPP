#!/usr/bin/python3
import argparse
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path

from .classes.Extractor import ArchiveExtractor
from .classes.LappContext import LappContext
from .modules.dispatcher import ArtefactDispatcher
from .postprocessors.UacTimelineBuilder import UacTimelineBuilder


class LinuxForensicArtefactParser:
    """Orchestrateur Principal de LAPP (Linux / UAC)."""

    def __init__(
        self,
        path_to_archive,
        output_directory,
        case_name,
        is_uac=True,
        machine_name="",
        separator="|",
        main_id="",
        artefact_config=None,
        main_config=None,
    ) -> None:
        self.ascii_art_lapp = r"""
            ██╗       █████╗  ██████╗ ██████╗ 
            ██║      ██╔══██╗ ██╔══██╗██╔══██╗
            ██║      ███████║ ██████╔╝██████╔╝
            ██║      ██╔══██║ ██╔═══╝ ██╔═══╝ 
            ███████╗ ██║  ██║ ██║     ██║     
            ╚══════╝   ╚═╝  ╚═╝ ╚═╝     ╚═╝     
    
            Linux Forensic Artefact Parser Project
            """
        print(self.ascii_art_lapp)
        self.is_uac = is_uac

        self.ctx = LappContext(
            path_to_archive,
            output_directory,
            case_name,
            machine_name,
            separator,
            main_id,
            artefact_config,
            main_config,
        )
        self.logger = self.ctx.logger

    def extract(self) -> Path:
        archive_path = Path(self.ctx.path_to_archive)
        if archive_path.is_dir():
            self.logger.info(f"[EXTRACTING] Input is already a directory: {archive_path}", header="INFO")
            return archive_path

        try:
            password = (self.ctx.artefact_config or {}).get("archive_password") or None
            extractor = ArchiveExtractor(str(self.ctx.extracted_main_dir), self.logger, password=password)
            self.logger.info("[EXTRACTING] archives", header="START")
            self.logger.info(f"[EXTRACTING] Got Archive {archive_path}", header="INFO")
            extractor.run(str(archive_path))
            self.logger.info("[EXTRACTING] archives", header="FINISHED")
            return self.ctx.extracted_main_dir
        except Exception as e:
            self.logger.error(f"[EXTRACTING] Error: {e}", header="ERROR")
            raise RuntimeError(f"Extraction failed for {archive_path}: {e}") from e

    def do_wazuh(self):
        self.logger.info("[LAPP][WAZUH]", header="START", indentation=1)
        self.logger.info("[LAPP][WAZUH] Pipeline à développer...", header="INFO", indentation=1)
        self.logger.info("[LAPP][WAZUH]", header="FINISHED", indentation=1)

    def _copy_live_response(self, target_dir: Path):
        """Copy UAC live_response directory into parsed/live_response if present."""
        dest_dir = self.ctx.parsed_dir / "live_response"
        found = False
        for candidate in target_dir.rglob("live_response"):
            if candidate.is_dir():
                shutil.copytree(candidate, dest_dir, dirs_exist_ok=True, symlinks=True)
                found = True
                self.logger.info(f"[LAPP][COPY] Dossier live_response copié vers {dest_dir}", header="INFO", indentation=1)
        if not found:
            self.logger.info("[LAPP][COPY] Aucun dossier live_response trouvé.", header="INFO", indentation=1)

    def do(self):
        """Le Chef d'Orchestre principal."""
        target_dir = self.extract()

        self._copy_live_response(target_dir)

        dispatcher = ArtefactDispatcher(self.ctx)
        dispatcher.run_discovery(target_dir)

        if self.ctx.main_config.get("uac_timeline", True):
            self.logger.info("[LAPP][TIMELINE] Génération de la timeline unifiée...", header="START", indentation=1)
            UacTimelineBuilder(self.ctx).build()

        if self.ctx.main_config.get("uac_ai_export", True):
            self.logger.info("[LAPP][AI_EXPORT] Génération de parsed_for_ia/...", header="START", indentation=1)
            app_root = str(Path(__file__).resolve().parent.parent)
            if app_root not in sys.path:
                sys.path.insert(0, app_root)
            from ai_export import build_parsed_for_ia
            build_parsed_for_ia(self.ctx.machine_working_folder_path, separator=self.ctx.separator, logger=self.logger)

        if self.ctx.main_config.get("wazuh", False):
            self.do_wazuh()

        self.logger.info("[LAPP] Fin de l'exécution.", header="FINISHED")


def parse_args():
    argument_parser = argparse.ArgumentParser(description="Solution to parse UAC/Linux archives")
    argument_parser.add_argument(
        "-a", "--archive", action="store", required=True, dest="archive", help="path to the linux archive or directory"
    )
    argument_parser.add_argument(
        "-o", "--output", action="store", required=True, dest="output_dir", help="dest where the result will be written"
    )
    argument_parser.add_argument(
        "-c", "--casename", action="store", required=True, dest="case_name", help="name of the case u working on"
    )
    argument_parser.add_argument(
        "-s", "--separator", action="store", required=False, dest="separator", default="|", help="csv separator"
    )
    argument_parser.add_argument(
        "-m", "--machine_name", action="store", required=False, dest="machine_name", default="", help="machine name"
    )
    argument_parser.add_argument(
        "-p", "--password", action="store", required=False, dest="password", default=None, help="archive password"
    )
    return argument_parser


if __name__ == "__main__":
    parser = parse_args()
    args = parser.parse_args()

    start_time = time.time()
    print(f"Started at {datetime.now().strftime('%m/%d/%Y, %H:%M:%S')}")

    artefact_cfg = {"archive_password": args.password} if args.password else None
    app = LinuxForensicArtefactParser(
        path_to_archive=args.archive,
        output_directory=args.output_dir,
        case_name=args.case_name,
        machine_name=args.machine_name,
        separator=args.separator,
        artefact_config=artefact_cfg,
    )
    app.do()
    print(f"Finished in {time.time() - start_time:.2f}s")
