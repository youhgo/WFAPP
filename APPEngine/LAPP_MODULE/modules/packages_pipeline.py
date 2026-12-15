from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacPackagesParser import UacPackagesParser


@register_pipeline(name="uac_packages")
class UacPackagesPipeline(BaseArtefactPipeline):
    """
    Parses UAC installed packages (dpkg, snap, pip) and Docker containers/images.
    """

    recommended = False
    DEFAULT_PATTERNS = {
        "dpkg": [r"live_response/packages/dpkg_-l\.txt$"],
        "snap": [r"live_response/packages/snap_list\.txt$"],
        "pip": [r"live_response/packages/pip_list\.txt$"],
        "docker_containers": [r"live_response/containers/docker_container_ls_--all_--size\.txt$"],
        "docker_images": [r"live_response/containers/docker_image_ls_--all\.txt$"],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_pkg_dir = self.context.parsed_dir / "packages"
        self.parser = UacPackagesParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_PACKAGES] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_pkg_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_PACKAGES] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
